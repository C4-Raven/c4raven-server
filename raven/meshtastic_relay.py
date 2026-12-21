"""Meshtastic gateway over USB, relayed by a browser.

A radio plugged into any computer is opened by the web UI with Web Serial. The page only moves
bytes: it de-frames what the radio sends (FromRadio protobufs) and posts them here, and frames
whatever this module hands back (ToRadio protobufs) onto the serial port. Everything Meshtastic is
decoded here.

The radio runs in MQTT client proxy mode (MQTT on, "proxy to client" on): it gives its client the
same ServiceEnvelope it would publish to a broker, and takes downlink envelopes the same way. So
uplink goes onto ``amq.topic`` exactly as if the radio had published it through the MQTT listener
(the MeshtasticController picks it up from there), and the outgoing envelopes the CoT parser and
the controller publish for the mesh are handed back to every relay whose radio has a matching
downlink channel. Each TAK user keeps their own node number on the mesh, as over real MQTT.

Sessions live in this process's memory: the server is a single gevent process. A session the page
stops polling expires after SESSION_TIMEOUT seconds.
"""

import base64
import binascii
import collections
import re
import secrets
import threading
import time

from meshtastic.protobuf import admin_pb2, channel_pb2, config_pb2, mesh_pb2, module_config_pb2, mqtt_pb2, portnums_pb2

# Generous: a browser can pause a page's timers for a while (the page ticks from a worker, but
# a laptop lid or a frozen tab still stops it)
SESSION_TIMEOUT = 180
POLL_INTERVAL_MS = 1000
HEARTBEAT_INTERVAL_MS = 60_000
MAX_FRAMES_PER_CALL = 200
# The serial API's frame limit (a 16-bit length, but firmware caps packets at 512 bytes)
MAX_FRAME_BYTES = 512
MAX_DOWNLINK_QUEUE = 200
MAX_SESSIONS_PER_USER = 4
# The radio's node list, passed on when it connects: nodes it heard this recently (the radio's own
# always), at most this many
NODEDB_MAX_AGE = 2 * 60 * 60
# The MQTT server address setup gives a relayed radio: see RelaySession.setup_plan
LOCAL_MQTT_ADDRESS = "127.0.0.1"
MAX_NODEDB = 300
BROADCAST = 0xFFFFFFFF

# A channel's global id (what it is called in MQTT topics) when its name is empty: the modem
# preset's display name, as the firmware's DisplayFormatters writes it
_PRESET_NAMES = {
    "LONG_FAST": "LongFast",
    "LONG_SLOW": "LongSlow",
    "VERY_LONG_SLOW": "VLongSlow",
    "MEDIUM_SLOW": "MediumSlow",
    "MEDIUM_FAST": "MediumFast",
    "SHORT_SLOW": "ShortSlow",
    "SHORT_FAST": "ShortFast",
    "LONG_MODERATE": "LongMod",
    "SHORT_TURBO": "ShortTurbo",
    "LONG_TURBO": "LongTurbo",
}

# A channel id that is safe as one routing-key word: no separators or wildcards
_CHANNEL_ID = re.compile(r"^[A-Za-z0-9_\-+]{1,32}$")
_GATEWAY_ID = re.compile(r"^![0-9a-f]{8}$")

class RelayError(ValueError):
    """The page sent something this relay refuses."""

def preset_name(preset: int) -> str:
    enum_name = config_pb2.Config.LoRaConfig.ModemPreset.Name(preset)
    if enum_name in _PRESET_NAMES:
        return _PRESET_NAMES[enum_name]
    return "".join(part.capitalize() for part in enum_name.split("_"))

def node_id(num: int) -> str:
    return "!{:08x}".format(num & 0xFFFFFFFF)

def to_radio_b64(message: mesh_pb2.ToRadio) -> str:
    return base64.b64encode(message.SerializeToString()).decode("ascii")

class RelaySession:
    def __init__(self, user_id):
        self.id = secrets.token_urlsafe(18)
        self.user_id = user_id
        self.config_id = secrets.randbelow(2**31 - 1) + 1
        self.last_seen = time.monotonic()
        self.node_num = None
        self.long_name = ""
        self.short_name = ""
        self.preset = 0
        # index -> {"name": str (empty: preset name), "uplink": bool, "downlink": bool}
        self.channels = {}
        self.mqtt = None
        # The radio's own settings, whole, so a setup changes only what it must (a set_channel or
        # set_module_config replaces the whole message: a key left out would be wiped)
        self.channel_protos = {}
        self.mqtt_config = None
        self.managed = False
        self.config_complete = False
        # The radio restarted: the page must wake its serial API and ask for its config again
        self.needs_hello = False
        self.setup_changes = []
        self.last_radio_error = ""
        # num -> NodeInfo: every node the radio knows, from its config dump
        self.nodes = {}
        self.nodedb_pending = False
        self.nodes_imported = 0
        self.uplinked = 0
        self.downlinked = 0
        self.refused = 0
        self.downlink = collections.deque(maxlen=MAX_DOWNLINK_QUEUE)

    # --------------------------------------------------------------- what the radio told us

    def channel_ids(self, downlink_only=False):
        ids = set()
        for channel in self.channels.values():
            if downlink_only and not channel["downlink"]:
                continue
            ids.add(channel["name"] or preset_name(self.preset))
        return ids

    def take(self, from_radio: mesh_pb2.FromRadio):
        """Updates what we know about the radio from one FromRadio frame. Returns the proxied
        MQTT message the frame carries, if any."""
        kind = from_radio.WhichOneof("payload_variant")
        if kind == "my_info":
            self.node_num = from_radio.my_info.my_node_num
        elif kind == "node_info":
            info = from_radio.node_info
            if self.node_num is not None and info.num == self.node_num:
                self.long_name = info.user.long_name
                self.short_name = info.user.short_name
            if info.num in self.nodes or len(self.nodes) < MAX_NODEDB:
                kept = mesh_pb2.NodeInfo()
                kept.CopyFrom(info)
                self.nodes[info.num] = kept
        elif kind == "channel":
            channel = from_radio.channel
            if channel.role == channel.Role.DISABLED:
                self.channels.pop(channel.index, None)
                self.channel_protos.pop(channel.index, None)
            else:
                kept = channel_pb2.Channel()
                kept.CopyFrom(channel)
                self.channel_protos[channel.index] = kept
                self.channels[channel.index] = {
                    "name": channel.settings.name,
                    "uplink": channel.settings.uplink_enabled,
                    "downlink": channel.settings.downlink_enabled,
                }
        elif kind == "config" and from_radio.config.WhichOneof("payload_variant") == "lora":
            self.preset = from_radio.config.lora.modem_preset
        elif kind == "config" and from_radio.config.WhichOneof("payload_variant") == "security":
            self.managed = from_radio.config.security.is_managed
        elif kind == "moduleConfig" and from_radio.moduleConfig.WhichOneof("payload_variant") == "mqtt":
            mqtt = from_radio.moduleConfig.mqtt
            self.mqtt_config = module_config_pb2.ModuleConfig.MQTTConfig()
            self.mqtt_config.CopyFrom(mqtt)
            self.mqtt = {
                "enabled": mqtt.enabled,
                "proxy_to_client": mqtt.proxy_to_client_enabled,
                "encryption": mqtt.encryption_enabled,
                "json": mqtt.json_enabled,
            }
        elif kind == "config_complete_id":
            if from_radio.config_complete_id == self.config_id:
                self.config_complete = True
                self.nodedb_pending = True
        elif kind == "rebooted":
            # The radio restarted: its config handshake starts over
            self.config_complete = False
            self.needs_hello = True
        elif kind == "mqttClientProxyMessage":
            return from_radio.mqttClientProxyMessage
        elif kind == "packet":
            self._note_admin_reply(from_radio.packet)
        return None

    def _note_admin_reply(self, packet):
        """Logs the radio's answers to a setup: a refusal would otherwise only show as settings
        that didn't stick."""
        if packet.WhichOneof("payload_variant") != "decoded":
            return
        from raven.extensions import logger

        port = packet.decoded.portnum
        if port == portnums_pb2.PortNum.ROUTING_APP:
            routing = mesh_pb2.Routing()
            try:
                routing.ParseFromString(packet.decoded.payload)
            except Exception:  # noqa: BLE001
                return
            if routing.WhichOneof("variant") == "error_reason" and routing.error_reason != mesh_pb2.Routing.NONE:
                self.last_radio_error = mesh_pb2.Routing.Error.Name(routing.error_reason)
                logger.warning("Meshtastic USB relay: radio {} refused a request: {}".format(
                    node_id(self.node_num or 0), self.last_radio_error))
        elif port == portnums_pb2.PortNum.ADMIN_APP:
            logger.info("Meshtastic USB relay: radio {} answered an admin request".format(node_id(self.node_num or 0)))

    def envelope_routing_key(self, proxy: mesh_pb2.MqttClientProxyMessage, topic_root: str):
        """The amq.topic routing key for an uplinked envelope, built from the envelope itself
        (never from the topic the page or radio supplied). None: not something to forward."""
        if proxy.WhichOneof("payload_variant") != "data":
            return None  # JSON (text) messages and map reports
        if "/2/e/" not in proxy.topic:
            return None
        if len(proxy.data) > MAX_FRAME_BYTES:
            raise RelayError("Envelope too large")
        envelope = mqtt_pb2.ServiceEnvelope()
        try:
            envelope.ParseFromString(proxy.data)
        except Exception as e:  # noqa: BLE001
            raise RelayError("Not a Meshtastic envelope") from e
        channel_id = envelope.channel_id
        gateway_id = envelope.gateway_id
        if not _CHANNEL_ID.match(channel_id) or channel_id == "PKI":
            return None
        if not _GATEWAY_ID.match(gateway_id):
            raise RelayError("Bad gateway id")
        if self.node_num is None or gateway_id != node_id(self.node_num):
            raise RelayError("Envelope is not from this radio")
        if channel_id not in self.channel_ids():
            return None
        return "{}.2.e.{}.{}".format(topic_root, channel_id, gateway_id)

    def restart_handshake(self):
        """Forgets what the radio said and returns the frames that ask it again (after it
        restarted, or the page reopened its port)."""
        self.config_id = secrets.randbelow(2**31 - 1) + 1
        self.config_complete = False
        self.needs_hello = False
        self.channels = {}
        self.channel_protos = {}
        self.mqtt = None
        self.mqtt_config = None
        self.nodes = {}
        self.nodedb_pending = False
        self.downlink.clear()
        return hello_frames(self)

    def nodedb_envelopes(self, topic_root, now=None):
        """The radio's node list as (routing key, envelope) pairs for the Meshtastic controller,
        so the radio and the nodes it has heard show up at once instead of at their next
        broadcast (node info goes out every few hours). The routing key's "nodedb" tells the
        controller not to re-broadcast them onto the mesh."""
        if self.node_num is None or not self.channel_protos:
            return []
        now = time.time() if now is None else now
        primary = self.channel_protos[min(self.channel_protos)]
        channel_id = primary.settings.name or preset_name(self.preset)
        if not _CHANNEL_ID.match(channel_id):
            return []
        gateway = node_id(self.node_num)
        routing_key = "{}.2.nodedb.{}.{}".format(topic_root, channel_id, gateway)
        out = []
        nodes = 0
        for num, info in self.nodes.items():
            own = num == self.node_num
            if not own:
                if info.via_mqtt or not info.last_heard or now - info.last_heard > NODEDB_MAX_AGE:
                    continue
            if not info.HasField("user"):
                continue
            user = mesh_pb2.User()
            user.CopyFrom(info.user)
            if not user.id:
                user.id = node_id(num)
            out.append((routing_key, self._envelope(num, channel_id, gateway, portnums_pb2.PortNum.NODEINFO_APP, user)))
            nodes += 1
            if info.HasField("position") and (info.position.latitude_i or info.position.longitude_i):
                out.append(
                    (routing_key, self._envelope(num, channel_id, gateway, portnums_pb2.PortNum.POSITION_APP, info.position))
                )
        self.nodes_imported = nodes
        return out

    @staticmethod
    def _envelope(num, channel_id, gateway, portnum, message):
        envelope = mqtt_pb2.ServiceEnvelope(channel_id=channel_id, gateway_id=gateway)
        packet = envelope.packet
        setattr(packet, "from", num)
        packet.to = BROADCAST
        packet.id = secrets.randbelow(2**31 - 1) + 1
        packet.decoded.portnum = portnum
        packet.decoded.payload = message.SerializeToString()
        return envelope.SerializeToString()

    # ------------------------------------------------------------------ setting the radio up

    def matching_channels(self, server_channel_ids):
        """Indexes of the radio's channels that a channel on the Meshtastic page bridges. Only
        these are ever touched: uplink on any other channel (the public LongFast one, say) would
        pour a mesh this server knows nothing about into it."""
        preset = preset_name(self.preset)
        return [
            index
            for index, channel in sorted(self.channel_protos.items())
            if (channel.settings.name or preset) in server_channel_ids
        ]

    def setup_plan(self, server_channel_ids):
        """What setup would change, as (admin messages, change names). Empty when the radio is
        already right."""
        messages, changes = [], []
        if self.mqtt_config is not None:
            mqtt = module_config_pb2.ModuleConfig.MQTTConfig()
            mqtt.CopyFrom(self.mqtt_config)
            mqtt.enabled = True
            mqtt.proxy_to_client_enabled = True
            mqtt.encryption_enabled = False
            mqtt.json_enabled = False
            # The radio never dials this address (proxy mode: the relay carries its MQTT), but the
            # firmware calls the server "private" only from it, and only for an IPv4 literal. On a
            # public one (the default mqtt.meshtastic.org) it uplinks no packet from another radio
            # unless that radio turned on "OK to MQTT", so most of the mesh would never reach
            # Raven. 127.0.0.1 is private to it: every radio on the bridged channels is uplinked.
            mqtt.address = LOCAL_MQTT_ADDRESS
            if mqtt != self.mqtt_config:
                for field, label in (
                    ("enabled", "mqtt_on"),
                    ("proxy_to_client_enabled", "proxy_on"),
                    ("encryption_enabled", "encryption_off"),
                    ("json_enabled", "json_off"),
                    ("address", "address_local"),
                ):
                    if getattr(mqtt, field) != getattr(self.mqtt_config, field):
                        changes.append(label)
                admin = admin_pb2.AdminMessage()
                admin.set_module_config.mqtt.CopyFrom(mqtt)
                messages.append(admin)
        for index in self.matching_channels(server_channel_ids):
            current = self.channel_protos[index]
            if current.settings.uplink_enabled and current.settings.downlink_enabled:
                continue
            channel = channel_pb2.Channel()
            channel.CopyFrom(current)
            channel.settings.uplink_enabled = True
            channel.settings.downlink_enabled = True
            admin = admin_pb2.AdminMessage()
            admin.set_channel.CopyFrom(channel)
            messages.append(admin)
            changes.append("channel:" + (current.settings.name or preset_name(self.preset)))
        return messages, changes

    def admin_frame(self, admin):
        """A ToRadio carrying one admin message for the radio itself, shaped as the Meshtastic
        Python library sends one to its local node (no session key: the serial client is local)."""
        message = mesh_pb2.ToRadio()
        packet = message.packet
        packet.to = self.node_num
        packet.id = secrets.randbelow(2**31 - 1) + 1
        packet.want_ack = True
        packet.decoded.portnum = portnums_pb2.PortNum.ADMIN_APP
        packet.decoded.payload = admin.SerializeToString()
        packet.decoded.want_response = True
        return to_radio_b64(message)

    def setup(self, server_channel_ids):
        """Queues the setup for the radio: one edit transaction, so the radio saves once and
        restarts once. Returns the change names (empty: nothing to do)."""
        if not self.config_complete or self.node_num is None:
            raise RelayError("The radio's settings have not been read yet")
        if self.managed:
            raise RelayError("The radio is in managed mode and refuses local changes")
        messages, changes = self.setup_plan(server_channel_ids)
        if not messages:
            return []
        begin = admin_pb2.AdminMessage(begin_edit_settings=True)
        commit = admin_pb2.AdminMessage(commit_edit_settings=True)
        for admin in [begin, *messages, commit]:
            self.downlink.append(self.admin_frame(admin))
        self.setup_changes = changes
        return changes

    def queue_downlink(self, channel_id: str, body: bytes):
        if not self.config_complete or channel_id not in self.channel_ids(downlink_only=True):
            return False
        message = mesh_pb2.ToRadio()
        message.mqttClientProxyMessage.topic = "raven/2/e/{}/outgoing".format(channel_id)
        message.mqttClientProxyMessage.data = body
        self.downlink.append(to_radio_b64(message))
        return True

    def problems(self, server_downlink_channels):
        """Plain-language reasons the radio won't relay (or won't hear TAK), for the page."""
        found = []
        if not self.config_complete:
            return found
        if self.managed:
            found.append("managed")
        if self.mqtt is not None:
            if not self.mqtt["enabled"]:
                found.append("mqtt_off")
            if not self.mqtt["proxy_to_client"]:
                found.append("proxy_off")
            if self.mqtt["encryption"]:
                found.append("encryption_on")
        if not any(c["uplink"] for c in self.channels.values()):
            found.append("no_uplink")
        if server_downlink_channels and not (self.channel_ids(downlink_only=True) & set(server_downlink_channels)):
            found.append("no_matching_downlink")
        return found

    def status(self, server_downlink_channels, server_channel_ids=None):
        preset = preset_name(self.preset)
        fixable = []
        if self.config_complete and not self.managed and server_channel_ids is not None:
            fixable = self.setup_plan(server_channel_ids)[1]
        return {
            "node_id": node_id(self.node_num) if self.node_num is not None else None,
            "long_name": self.long_name,
            "short_name": self.short_name,
            "ready": self.config_complete,
            "channels": [
                {"index": index, "name": c["name"] or preset, "uplink": c["uplink"], "downlink": c["downlink"]}
                for index, c in sorted(self.channels.items())
            ],
            "uplinked": self.uplinked,
            "nodes_imported": self.nodes_imported,
            "downlinked": self.downlinked,
            "refused": self.refused,
            "problems": self.problems(server_downlink_channels),
            # What setup would change now; empty: nothing it can fix
            "fixable": fixable,
            "matching_channels": (
                len(self.matching_channels(server_channel_ids)) if server_channel_ids is not None else 0
            ),
        }

class RelayHub:
    """The live relay sessions, and the one RabbitMQ consumer that feeds their downlink."""

    def __init__(self):
        self._lock = threading.Lock()
        self._sessions = {}
        self._consumer = None

    # ------------------------------------------------------------------ sessions

    def _expire(self):
        cutoff = time.monotonic() - SESSION_TIMEOUT
        for sid in [sid for sid, s in self._sessions.items() if s.last_seen < cutoff]:
            del self._sessions[sid]

    def open(self, user_id):
        with self._lock:
            self._expire()
            mine = [s for s in self._sessions.values() if s.user_id == user_id]
            if len(mine) >= MAX_SESSIONS_PER_USER:
                oldest = min(mine, key=lambda s: s.last_seen)
                del self._sessions[oldest.id]
            session = RelaySession(user_id)
            self._sessions[session.id] = session
            return session

    def get(self, session_id, user_id):
        with self._lock:
            self._expire()
            session = self._sessions.get(session_id)
            if session is None or session.user_id != user_id:
                return None
            session.last_seen = time.monotonic()
            return session

    def close(self, session_id, user_id):
        with self._lock:
            session = self._sessions.get(session_id)
            if session is not None and session.user_id == user_id:
                del self._sessions[session_id]
                return True
            return False

    def active(self):
        with self._lock:
            self._expire()
            return bool(self._sessions)

    def drain(self, session):
        with self._lock:
            frames = list(session.downlink)
            session.downlink.clear()
            session.downlinked += len(frames)
            return frames

    # ------------------------------------------------------------------ downlink

    def deliver(self, routing_key: str, body: bytes):
        """One outgoing envelope from amq.topic: hand it to every relay that wants its channel."""
        parts = routing_key.split(".")
        if len(parts) != 5 or parts[1] != "2" or parts[2] != "e" or parts[4] != "outgoing":
            return 0
        channel_id = parts[3]
        delivered = 0
        with self._lock:
            for session in self._sessions.values():
                if session.queue_downlink(channel_id, body):
                    delivered += 1
        return delivered

    def ensure_consumer(self, app):
        with self._lock:
            if self._consumer is not None and self._consumer.is_alive():
                return
            self._consumer = threading.Thread(target=self._consume, args=(app,), daemon=True, name="mesh-relay-downlink")
            self._consumer.start()

    def _consume(self, app):
        import pika

        from raven.extensions import logger

        topic = app.config.get("RAVEN_MESHTASTIC_TOPIC") or "raven"
        while self.active():
            connection = None
            try:
                connection = pika.BlockingConnection(
                    pika.ConnectionParameters(
                        host=app.config.get("RAVEN_RABBITMQ_SERVER_ADDRESS"),
                        credentials=pika.PlainCredentials(
                            app.config.get("RAVEN_RABBITMQ_USERNAME"), app.config.get("RAVEN_RABBITMQ_PASSWORD")
                        ),
                        connection_attempts=1,
                        socket_timeout=5,
                        blocked_connection_timeout=5,
                    )
                )
                channel = connection.channel()
                queue = channel.queue_declare(queue="", exclusive=True, auto_delete=True).method.queue
                channel.queue_bind(exchange="amq.topic", queue=queue, routing_key="{}.2.e.*.outgoing".format(topic))
                channel.basic_consume(
                    queue=queue,
                    auto_ack=True,
                    on_message_callback=lambda _ch, deliver, _props, body: self.deliver(deliver.routing_key, body),
                )
                while self.active():
                    connection.process_data_events(time_limit=1)
            except Exception as e:  # noqa: BLE001
                logger.warning("Meshtastic USB relay downlink: {}".format(e))
                time.sleep(5)
            finally:
                if connection is not None and connection.is_open:
                    try:
                        connection.close()
                    except Exception:  # noqa: BLE001
                        pass

hub = RelayHub()

def decode_frames(frames):
    """The page's base64 FromRadio frames, parsed. Raises RelayError on anything malformed."""
    if not isinstance(frames, list):
        raise RelayError("frames must be a list")
    if len(frames) > MAX_FRAMES_PER_CALL:
        raise RelayError("Too many frames")
    parsed = []
    for frame in frames:
        if not isinstance(frame, str) or len(frame) > (MAX_FRAME_BYTES * 4) // 3 + 4:
            raise RelayError("Frame too large")
        try:
            raw = base64.b64decode(frame, validate=True)
        except (binascii.Error, ValueError) as e:
            raise RelayError("Frame is not base64") from e
        message = mesh_pb2.FromRadio()
        try:
            message.ParseFromString(raw)
        except Exception:  # noqa: BLE001
            # Noise that happened to look like a frame: the radio's own log output can
            continue
        parsed.append(message)
    return parsed

def hello_frames(session):
    want_config = mesh_pb2.ToRadio(want_config_id=session.config_id)
    return [to_radio_b64(want_config)]

def heartbeat_frame():
    return to_radio_b64(mesh_pb2.ToRadio(heartbeat=mesh_pb2.Heartbeat()))
