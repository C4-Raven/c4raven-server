"""Bridge between Meshtastic MQTT traffic and TAK.

RabbitMQ's MQTT plugin maps Meshtastic topics ``<root>/2/e/<channel>/<!nodeid>`` onto the ``amq.topic``
exchange as ``<root>.2.e.<channel>.<!nodeid>``. This consumer decrypts each envelope with its channel PSK,
turns positions, node info, text, telemetry and ATAK-plugin packets into CoT plus EUD/point rows, publishes
the CoT to the internal exchanges, and re-broadcasts the untouched envelope to the other downlink channels.
Messages ending in ``outgoing`` are TAK-to-mesh traffic produced by the CoT parser and are ignored.
"""

import base64
import datetime
import json
import secrets
import math
import uuid
import xml.etree.ElementTree as ET
import zlib

import pika
import unishox2
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from bs4 import BeautifulSoup, Tag
from meshtastic import BROADCAST_NUM, protocols
from meshtastic.protobuf import mesh_pb2, mqtt_pb2, portnums_pb2
import sqlalchemy
from sqlalchemy.exc import IntegrityError

from raven import mesh_chunks
from raven.controllers.rabbitmq_client import RabbitMQClient
from raven.proto import atak_pb2

NAMESPACE = "/socket.io"
DEFAULT_PSK_SHORTHAND = "AQ=="
DEFAULT_PSK = "1PG7OiApB1nwvP+rz05pAQ=="
COT_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

PortNum = portnums_pb2.PortNum

# A map item from a Raven Mesh phone: a TAKPacket detail holding one zlib-deflated CoT <event>
# (the same limits as the CoT parser's downlink, raven.cot_parser.cot_parser._share_with_mesh)
MESH_DETAIL_MAX = 2048
MESH_DETAIL_INFLATED_MAX = 16384


def _hex_id(number: int) -> str:
    return "{:08x}".format(number)


def _same_node(a, b) -> bool:
    """Compare two hex node ids regardless of zero padding."""
    try:
        return int(str(a), 16) == int(str(b), 16)
    except (TypeError, ValueError):
        return False


def _unishox(data) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8", errors="surrogateescape")
    if not data:
        return ""
    return unishox2.decompress(bytes(data), max(len(data) * 8, 256))


def _tak_text(packet, value) -> str:
    """A TAKPacket text field. Radios unishox2-compress them for LoRa and set is_compressed, and a
    gateway uplinks the packet as it was sent; an uncompressed packet carries plain UTF-8."""
    if packet.is_compressed:
        return _unishox(value)
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value or ""


# TAKPacket enum names as ATAK writes them in <__group>: "Dark_Blue" -> "Dark Blue",
# "TeamMember" -> "Team Member" (the reverse of cot_parser._tak_group)
_ROLE_NAMES = {"TeamMember": "Team Member", "TeamLead": "Team Lead", "ForwardObserver": "Forward Observer"}


def _team_name(value) -> str:
    return atak_pb2.Team.Name(value).replace("_", " ")


def _role_name(value) -> str:
    name = atak_pb2.MemberRole.Name(value)
    return _ROLE_NAMES.get(name, name)


def _gateway_uid(gateway_id) -> str | None:
    """The euds uid of the radio that uplinked an envelope ("!a1b2c3d4" -> "a1b2c3d4"), the way
    Meshtastic nodes are stored, or None when the envelope doesn't say."""
    try:
        return _hex_id(int(str(gateway_id).lstrip("!"), 16))
    except (TypeError, ValueError):
        return None


def _inflate_detail(data) -> str | None:
    """The CoT text in a TAKPacket detail, or None: over MESH_DETAIL_MAX deflated, more than
    MESH_DETAIL_INFLATED_MAX inflated (a zip bomb stops there), truncated, or not UTF-8."""
    data = bytes(data or b"")
    if not data or len(data) > MESH_DETAIL_MAX:
        return None
    inflater = zlib.decompressobj()
    try:
        text = inflater.decompress(data, MESH_DETAIL_INFLATED_MAX)
    except zlib.error:
        return None
    if inflater.unconsumed_tail or not inflater.eof:
        return None
    try:
        return text.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _detail_event(text) -> ET.Element | None:
    """The one CoT <event> a mesh map item may carry, without <marti> or <__serverdestination>
    (a phone must not address the server's routing), or None when it is anything else: no DTD
    or entities, the root is a single event with a uid, a type and a point with a real position."""
    lowered = text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        return None
    soup = BeautifulSoup(text, "xml")
    roots = [child for child in soup.contents if isinstance(child, Tag)]
    if len(roots) != 1 or roots[0].name != "event" or len(soup.find_all("event")) != 1:
        return None
    event = roots[0]
    if not event.attrs.get("uid") or not event.attrs.get("type"):
        return None
    point = event.find("point", recursive=False)
    if point is None:
        return None
    try:
        lat, lon = float(point.attrs["lat"]), float(point.attrs["lon"])
    except (KeyError, ValueError):
        return None
    if not (math.isfinite(lat) and math.isfinite(lon) and -90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    for tag in event.find_all(["marti", "__serverdestination"]):
        tag.decompose()
    try:
        return ET.fromstring(str(event))
    except ET.ParseError:
        return None


def _cot_time(moment: datetime.datetime) -> str:
    return moment.strftime(COT_TIME_FORMAT)


# What we know about a mesh node before it has told us anything: no fix (CoT's "unknown" altitude),
# no telemetry, and the default Cyan team member presence.
_UNKNOWN_NODE = {
    "hw_model": "",
    "short_name": "",
    "macaddr": "",
    "firmware_version": "",
    "uid": None,
    "team": "Cyan",
    "role": "Team Member",
    "last_lat": "0.0",
    "last_lon": "0.0",
    "last_alt": "9999999.0",
    "course": "0.0",
    "speed": "0.0",
    "battery": 0,
    "voltage": 0,
    "uptime": 0,
}


def _node_record(node_id: str, **known) -> dict:
    """A fresh tracking record for node_id, with any known fields laid over the defaults."""
    record = dict(_UNKNOWN_NODE, meshtastic_id=node_id)
    record.update(known)
    return record


def _new_record(node_id: str) -> dict:
    tail = node_id[-4:]
    return _node_record(node_id, short_name=tail, long_name=f"Meshtastic {tail}")


class MeshtasticController(RabbitMQClient):
    def __init__(self, context):
        # The radio that uplinked the envelope being handled (see on_message)
        self.gateway_uid = None
        # Raven Mesh chunked TAKPackets being put back together (raven/mesh_chunks.py)
        self.chunks = mesh_chunks.Reassembler()
        self.node_names = {}
        self.meshtastic_devices = {}
        # Radio node id -> the "groups" keys of the enrolled ATAK phone paired with it
        self.phone_routes = {}
        # The base constructor starts the connection, so state must exist before it is called
        self.context = context
        from raven.extensions import db, logger

        self.logger = logger
        self.db = db
        self.get_euds()
        self.get_channels()
        super().__init__(context)

    # ------------------------------------------------------------------ startup

    def get_euds(self):
        """Seed the node table with every known EUD so mesh traffic can be matched to its callsign."""
        from raven.models.EUD import EUD

        with self.context:
            session = self.db.session
            for eud in session.execute(self.db.select(EUD)).scalars().all():
                if not eud.meshtastic_id:
                    # Give the device a stable random 32-bit node number the first time we see it
                    eud.meshtastic_id = secrets.randbits(32)
                    session.commit()
                self.meshtastic_devices[eud.uid] = _node_record(
                    format(eud.meshtastic_id, "x"),
                    uid=eud.uid,
                    long_name=eud.callsign,
                    hw_model=eud.device,
                    firmware_version=eud.version,
                    macaddr=eud.meshtastic_macaddr,
                )

    def get_channels(self):
        from raven.models.Meshtastic import MeshtasticChannel

        with self.context:
            channels = {}
            rows = self.db.session.execute(self.db.select(MeshtasticChannel)).scalars().all()
            for channel in rows:
                if channel.downlink_enabled:
                    channels[channel.name] = channel.psk
            self.context.app.config["RAVEN_MESHTASTIC_DOWNLINK_CHANNELS"] = channels

    # ------------------------------------------------------------------ RabbitMQ

    @property
    def _config(self):
        return self.context.app.config

    def _ttl_properties(self):
        return pika.BasicProperties(expiration=str(self._config.get("RAVEN_RABBITMQ_TTL")))

    def on_channel_open(self, channel):
        self.rabbit_channel = channel
        channel.add_on_close_callback(self.on_close)
        channel.queue_declare(queue="meshtastic")
        channel.queue_bind(exchange="amq.topic", queue="meshtastic", routing_key="#")
        channel.basic_consume(queue="meshtastic", on_message_callback=self.on_message, auto_ack=True)
        self.is_consuming = True

    def on_message(self, unused_channel, basic_deliver, properties, body):
        routing_key = basic_deliver.routing_key or ""
        if routing_key.endswith("outgoing"):
            return
        parts = routing_key.split(".")
        if len(parts) < 4:
            return
        source_channel = parts[3]
        self.current_channel = source_channel
        # <root>.2.nodedb.<channel>.<!gateway>: a USB gateway's node list (raven/meshtastic_relay.py),
        # turned into EUDs like any other traffic but never re-broadcast onto the mesh
        from_nodedb = parts[2] == "nodedb"

        try:
            envelope = mqtt_pb2.ServiceEnvelope()
            envelope.ParseFromString(body)
        except Exception as e:  # noqa: BLE001
            self.logger.error("Failed to parse Meshtastic envelope on {}: {}".format(routing_key, e))
            return
        packet = envelope.packet
        self.gateway_uid = _gateway_uid(envelope.gateway_id)

        from_id = _hex_id(getattr(packet, "from"))
        to_id = "all" if packet.to == BROADCAST_NUM else _hex_id(packet.to)
        if from_id not in self.meshtastic_devices:
            self.meshtastic_devices[from_id] = _new_record(from_id)

        if packet.HasField("encrypted") and not packet.HasField("decoded"):
            try:
                packet = self.decrypt(packet, source_channel)
            except Exception as e:  # noqa: BLE001
                self.logger.warning("Failed to decrypt Meshtastic packet from {}: {}".format(from_id, e))
                return

        portnum = packet.decoded.portnum
        payload = packet.decoded.payload
        known = protocols.get(portnum)
        if known is None:
            if portnum == PortNum.PRIVATE_APP:
                self._handle_chunk(packet, payload, from_id, to_id, source_channel)
                return
            if portnum == PortNum.ATAK_PLUGIN:
                try:
                    tak_packet = atak_pb2.TAKPacket()
                    tak_packet.ParseFromString(payload)
                    self._convert_and_publish(tak_packet, from_id, to_id, portnum)
                except Exception as e:  # noqa: BLE001
                    self.logger.error("Failed to handle ATAK plugin packet from {}: {}".format(from_id, e))
            return

        try:
            if known.protobufFactory is None:
                self._convert_and_publish(payload, from_id, to_id, portnum)
            else:
                pb = known.protobufFactory()
                pb.ParseFromString(payload)
                if portnum == PortNum.NODEINFO_APP:
                    self.node_names[getattr(packet, "from")] = pb.short_name
                    if self.rabbit_channel is not None:
                        self.rabbit_channel.queue_declare(queue=from_id)
                self._convert_and_publish(pb, from_id, to_id, portnum)
        except Exception as e:  # noqa: BLE001
            self.logger.error("Failed to handle Meshtastic {} packet from {}: {}".format(known.name, from_id, e))

        if not from_nodedb:
            self._rebroadcast(routing_key, source_channel, body)

    # ------------------------------------------------------------------ Raven Mesh chunks

    def _handle_chunk(self, packet, payload, from_id, to_id, source_channel):
        """A DATA frame of a chunked TAKPacket (raven/mesh_chunks.py): once the set is complete,
        handle it like an ATAK_PLUGIN packet and send the sender a receipt; a duplicate of a
        delivered set only gets the receipt again (its earlier one was lost)."""
        try:
            frame = mesh_chunks.parse(payload)
        except mesh_chunks.FrameError:
            return  # someone else's PRIVATE_APP traffic
        if frame["type"] != mesh_chunks.TYPE_DATA:
            return  # receipts are for the phones
        sender = getattr(packet, "from")
        result = self.chunks.add(sender, frame, source_channel)
        if result is not None:
            content, first = result
            if first:
                try:
                    tak_packet = atak_pb2.TAKPacket()
                    tak_packet.ParseFromString(content)
                    self._convert_and_publish(tak_packet, from_id, to_id, PortNum.ATAK_PLUGIN)
                except Exception as e:  # noqa: BLE001
                    self.logger.error("Failed to handle chunked ATAK packet from {}: {}".format(from_id, e))
            self._send_receipt(sender, frame["msg_id"], (), source_channel)
        for stalled_sender, msg_id, missing, channel in self.chunks.stalled():
            self._send_receipt(stalled_sender, msg_id, missing, channel)

    def _server_node(self) -> int:
        """The node number the server's receipts come from: stable per server (its topic), never
        a real radio's broadcast address."""
        import zlib

        topic = str(self._config.get("RAVEN_MESHTASTIC_TOPIC") or "raven")
        return (zlib.crc32(b"raven-mesh:" + topic.encode()) & 0x7FFFFFFF) | 0x10000000

    PING_EVERY_S = 300

    def _ping_phone(self, from_id):
        """Tells a phone heard over the mesh that this server hears it: a receipt for message 0
        (which the Raven Mesh plugin never uses) through the gateway, at most every few minutes.
        The plugin shows "Connected over the mesh" while such packets keep arriving."""
        now = datetime.datetime.now(datetime.timezone.utc).timestamp()
        pings = getattr(self, "phone_pings", None)
        if pings is None:
            pings = self.phone_pings = {}
        key = str(from_id)
        if now - pings.get(key, 0) < self.PING_EVERY_S:
            return
        pings[key] = now
        try:
            self._send_receipt(int(key, 16), 0, (), getattr(self, "current_channel", None))
        except Exception as e:  # noqa: BLE001
            self.logger.error("Failed to ping {} over the mesh: {}".format(key, e))

    def _send_receipt(self, sender, msg_id, missing, channel):
        """A RECEIPT frame to the sender's radio through the gateway (downlink channels only)."""
        if not channel or channel not in (self._config.get("RAVEN_MESHTASTIC_DOWNLINK_CHANNELS") or {}):
            return
        packet = mesh_pb2.MeshPacket()
        packet.id = secrets.randbits(32) or 1
        setattr(packet, "from", self._server_node())
        packet.to = sender & 0xFFFFFFFF
        packet.hop_limit = 3
        # Firmware 2.8 drops packets without hop_start ("pre-hop drop: hop_start invalid/missing")
        packet.hop_start = 3
        packet.want_ack = False
        packet.decoded.portnum = PortNum.PRIVATE_APP
        packet.decoded.payload = mesh_chunks.receipt(msg_id, missing)
        envelope = mqtt_pb2.ServiceEnvelope()
        envelope.packet.CopyFrom(packet)
        envelope.channel_id = channel
        envelope.gateway_id = "Raven"
        topic = self._config.get("RAVEN_MESHTASTIC_TOPIC")
        try:
            self._publish("amq.topic", "{}.2.e.{}.outgoing".format(topic, channel), envelope.SerializeToString())
        except Exception as e:  # noqa: BLE001
            self.logger.error("Failed to send a Raven Mesh receipt to {}: {}".format(_hex_id(sender), e))

    def _rebroadcast(self, routing_key, source_channel, body):
        topic = self._config.get("RAVEN_MESHTASTIC_TOPIC")
        for channel_name in list(self._config.get("RAVEN_MESHTASTIC_DOWNLINK_CHANNELS") or {}):
            if channel_name == source_channel:
                continue
            prefix = "{}.2.e.{}.".format(topic, channel_name)
            if routing_key.startswith(prefix):
                continue
            try:
                self.rabbit_channel.basic_publish(
                    exchange="amq.topic",
                    routing_key=prefix + "outgoing",
                    body=body,
                    properties=self._ttl_properties(),
                )
            except Exception as e:  # noqa: BLE001
                self.logger.error("Failed to re-broadcast Meshtastic packet to {}: {}".format(channel_name, e))

    def decrypt(self, mesh_packet, channel_name):
        channels = self._config.get("RAVEN_MESHTASTIC_DOWNLINK_CHANNELS") or {}
        if channel_name not in channels or not mesh_packet.HasField("encrypted"):
            return mesh_packet

        psk = channels[channel_name]
        if psk == DEFAULT_PSK_SHORTHAND:
            psk = DEFAULT_PSK
        key = base64.b64decode(psk)
        nonce = mesh_packet.id.to_bytes(8, "little") + getattr(mesh_packet, "from").to_bytes(8, "little")
        decryptor = Cipher(algorithms.AES(key), modes.CTR(nonce)).decryptor()
        plaintext = decryptor.update(mesh_packet.encrypted) + decryptor.finalize()

        data = mesh_pb2.Data()
        data.ParseFromString(plaintext)

        decrypted = mesh_pb2.MeshPacket()
        decrypted.CopyFrom(mesh_packet)
        decrypted.ClearField("encrypted")
        decrypted.decoded.CopyFrom(data)
        return decrypted

    # ------------------------------------------------------------------ conversion

    def _record(self, from_id) -> dict:
        record = self.meshtastic_devices.get(from_id)
        if record is None:
            record = _new_record(from_id)
            self.meshtastic_devices[from_id] = record
        return record

    def cot(self, pb, from_id, to_id, portnum, how="m-g", cot_type="a-f-G-U-C", uid=None):
        record = self._record(from_id)
        if not uid:
            uid = record.get("uid") or from_id
        sent_at = datetime.datetime.now(datetime.timezone.utc)
        stamp = _cot_time(sent_at)
        stale_after = _cot_time(sent_at + datetime.timedelta(days=1))

        event = ET.Element("event", how=how, type=cot_type, version="2.0", uid=uid)
        event.set("start", stamp)
        event.set("time", stamp)
        event.set("stale", stale_after)
        ET.SubElement(
            event,
            "point",
            {
                "ce": "9999999.0",
                "le": "9999999.0",
                "hae": str(record.get("last_alt")),
                "lat": str(record.get("last_lat")),
                "lon": str(record.get("last_lon")),
            },
        )
        detail = ET.SubElement(event, "detail")

        is_chat = portnum == PortNum.TEXT_MESSAGE_APP or (
            portnum == PortNum.ATAK_PLUGIN and isinstance(pb, atak_pb2.TAKPacket) and pb.HasField("chat")
        )
        if is_chat:
            return event

        ET.SubElement(
            detail,
            "takv",
            {
                "device": str(record.get("hw_model") or ""),
                "version": str(record.get("firmware_version") or ""),
                "platform": "Meshtastic",
                "os": "Meshtastic",
                "macaddr": str(record.get("macaddr") or ""),
                "meshtastic_id": str(record.get("meshtastic_id") or ""),
            },
        )
        ET.SubElement(detail, "contact", {"callsign": str(record.get("long_name")), "endpoint": "MQTT"})
        ET.SubElement(detail, "uid", {"Droid": str(record.get("long_name"))})
        ET.SubElement(detail, "precisionlocation", {"altsrc": "GPS", "geopointsrc": "GPS"})
        ET.SubElement(detail, "status", {"battery": str(record.get("battery"))})
        ET.SubElement(
            detail, "track", {"course": str(record.get("course") or "0.0"), "speed": str(record.get("speed") or "0.0")}
        )
        ET.SubElement(detail, "__group", {"name": str(record.get("team")), "role": str(record.get("role"))})
        return event

    def _tak_device(self, uid):
        """The callsign ("" when it has none) of the device whose uid a mesh chat is addressed
        to, else None: the chat went to a room ("All Chat Rooms", a team...)."""
        if not uid or uid == "All Chat Rooms":
            return None
        from raven.models.EUD import EUD

        with self.context:
            try:
                eud = self.db.session.execute(self.db.select(EUD).where(EUD.uid == uid)).scalar_one_or_none()
            except Exception as e:  # noqa: BLE001
                self.db.session.rollback()
                self.logger.error("Failed to look up chat recipient {}: {}".format(uid, e))
                return None
            return None if eud is None else (eud.callsign or "")

    @staticmethod
    def _user_group_keys(session, user_id):
        """The "groups" routing keys a device of this account publishes to when it is connected
        directly (its enabled IN groups, else __ANON__): what the CoT parser's route_cot uses, so
        a phone heard over the mesh reaches the same people as over LTE."""
        from raven.models.Group import Group
        from raven.models.GroupUser import GroupUser

        if not user_id:
            return ["__ANON__.OUT"]
        names = session.execute(
            sqlalchemy.select(Group.name)
            .join(GroupUser, GroupUser.group_id == Group.id)
            .where(GroupUser.user_id == user_id, GroupUser.direction == "IN", GroupUser.enabled.is_(True))
        ).scalars().all()
        return ["{}.OUT".format(n) for n in names] or ["__ANON__.OUT"]

    def note_phone_on_mesh(self, uid, from_id) -> bool:
        """A TAK device this server already knows (an ATAK phone with its own euds row) heard over
        the mesh through its paired radio: keep the row as it is (its platform, callsign, account,
        meshtastic_id and last_rx_at) and only record when it was heard that way (mesh_rx_at), its
        radio (mesh_radio_id), and, unless it is connected to the server directly right now, that
        the mesh now carries it (transport "mesh", relayed_by the gateway radio). That keeps the account online on the Users page
        while the phone has no LTE (raven.models.user) and stops the CoT parser echoing its
        positions back onto the mesh. EudHandler's connection_facts clears both when the phone
        reconnects. False when uid isn't such a device (a new one, or a Meshtastic node)."""
        from raven import radio_link
        from raven.models.EUD import EUD

        with self.context:
            session = self.db.session
            try:
                eud = session.execute(self.db.select(EUD).where(EUD.uid == uid)).scalar_one_or_none()
                if eud is None or eud.platform == "Meshtastic" or eud.federated_from:
                    self.phone_routes.pop(str(from_id), None)
                    return False
                self.phone_routes[str(from_id)] = self._user_group_keys(session, eud.user_id)
                self._ping_phone(from_id)
                now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
                eud.mesh_radio_id = int(str(from_id), 16)
                eud.mesh_rx_at = now
                direct = eud.last_status == "Connected" and eud.connection_transport != radio_link.TRANSPORT_MESH
                announce = False
                if not direct:
                    announce = eud.connection_transport != radio_link.TRANSPORT_MESH
                    eud.connection_transport = radio_link.TRANSPORT_MESH
                    eud.relayed_by = self.gateway_uid
                    eud.last_event_time = now
                session.commit()
            except Exception as e:  # noqa: BLE001
                session.rollback()
                self.logger.error("Failed to note {} heard over the mesh: {}".format(uid, e))
                return True
            if announce:
                try:
                    self.socketio.emit("eud", eud.to_json(), namespace=NAMESPACE)
                except Exception as e:  # noqa: BLE001
                    self.logger.error("Failed to emit EUD {}: {}".format(uid, e))
            return True

    def insert_or_update_eud(self, uid, from_id, update_if_exists=True):
        from raven.models.EUD import EUD
        from raven.models.Team import Team

        record = self._record(from_id)
        with self.context:
            eud = EUD()
            eud.uid = uid
            eud.callsign = record.get("long_name")
            eud.device = str(record.get("hw_model")) if record.get("hw_model") is not None else None
            eud.os = "Meshtastic"
            eud.platform = "Meshtastic"
            eud.version = record.get("firmware_version")
            eud.team_role = record.get("role")
            eud.meshtastic_id = int(str(record.get("meshtastic_id")), 16)
            eud.meshtastic_macaddr = record.get("macaddr")

            team = self.db.session.execute(self.db.select(Team).filter_by(name=record.get("team"))).scalar_one_or_none()
            if team is not None:
                eud.team_id = team.id

            try:
                self.socketio.emit("eud", eud.to_json(), namespace=NAMESPACE)
            except Exception as e:  # noqa: BLE001
                self.logger.error("Failed to emit Meshtastic EUD {}: {}".format(uid, e))

            try:
                self.db.session.add(eud)
                self.db.session.commit()
            except IntegrityError:
                self.db.session.rollback()
                if update_if_exists:
                    self.db.session.execute(self.db.update(EUD).where(EUD.uid == uid).values(**eud.serialize()))
                    self.db.session.commit()

    def position(self, pb, from_id, to_id, portnum):
        from raven.models.EUD import EUD
        from raven.models.Point import Point

        record = self._record(from_id)
        try:
            if portnum == PortNum.MAP_REPORT_APP and pb.firmware_version != record.get("firmware_version"):
                try:
                    with self.context:
                        eud = self.db.session.execute(self.db.select(EUD).filter_by(uid=from_id)).scalar_one()
                        eud.version = pb.firmware_version
                        eud.device = str(pb.hw_model)
                        eud.callsign = pb.long_name
                        self.db.session.commit()
                except Exception as e:  # noqa: BLE001
                    self.logger.debug("Could not update Meshtastic EUD {} from map report: {}".format(from_id, e))
                try:
                    record["firmware_version"] = pb.firmware_version
                    record["hw_model"] = mesh_pb2.HardwareModel.Name(pb.hw_model)
                    record["long_name"] = pb.long_name or "Meshtastic {}".format(from_id)
                    record["short_name"] = pb.short_name or from_id[-4:]
                except Exception as e:  # noqa: BLE001
                    self.logger.debug("Could not apply map report from {}: {}".format(from_id, e))

            record["last_lat"] = pb.latitude_i * 1e-7
            record["last_lon"] = pb.longitude_i * 1e-7
            record["last_alt"] = pb.altitude
            if portnum == PortNum.POSITION_APP:
                record["course"] = pb.ground_track or "0.0"
                record["speed"] = pb.ground_speed or "0.0"

            self.insert_or_update_eud(from_id, from_id, update_if_exists=False)

            with self.context:
                point = Point(
                    uid=str(uuid.uuid4()),
                    device_uid=from_id,
                    latitude=record["last_lat"],
                    longitude=record["last_lon"],
                    hae=float(record["last_alt"]),
                    course=float(record["course"]),
                    speed=float(record["speed"]),
                    timestamp=datetime.datetime.now(datetime.timezone.utc),
                )
                self.db.session.add(point)
                self.db.session.commit()
                self.socketio.emit("point", point.to_json(), namespace=NAMESPACE)

            return self.cot(pb, from_id, to_id, portnum)
        except Exception as e:  # noqa: BLE001
            self.logger.error("Failed to handle Meshtastic position from {}: {}".format(from_id, e))
            return None

    def node_info(self, pb, from_id, to_id, portnum):
        record = self._record(from_id)
        record["hw_model"] = mesh_pb2.HardwareModel.Name(pb.hw_model)
        record["long_name"] = pb.long_name or "Meshtastic {}".format(from_id[-4:])
        record["short_name"] = pb.short_name or from_id[-4:]
        record["macaddr"] = base64.b64encode(pb.macaddr).decode("ascii") if pb.macaddr else ""
        self.insert_or_update_eud(from_id, from_id, update_if_exists=True)
        return self.cot(pb, from_id, to_id, portnum)

    def _chatroom_for(self, to_id):
        if to_id == "all":
            return "All Chat Rooms"
        for record in list(self.meshtastic_devices.values()):
            if record.get("uid") and _same_node(record.get("meshtastic_id"), to_id):
                return record["uid"]
        return "All Chat Rooms"

    def _geochat(self, event, from_uid, callsign, chatroom, chat_id, to, message):
        detail = event.find("detail")
        message_id = str(uuid.uuid4())
        event.set("uid", "GeoChat.{}.{}.{}".format(from_uid, chat_id, message_id))
        chat = ET.SubElement(
            detail,
            "__chat",
            {
                "chatroom": chatroom,
                "groupOwner": "false",
                "id": chat_id,
                "messageId": message_id,
                "parent": "RootContactGroup",
                "senderCallsign": callsign,
            },
        )
        ET.SubElement(chat, "chatgrp", {"id": chat_id, "uid0": from_uid, "uid1": chat_id})
        ET.SubElement(detail, "link", {"relation": "p-p", "type": "a-f-G-U-C", "uid": from_uid})
        remarks = ET.SubElement(
            detail,
            "remarks",
            {
                "source": "BAO.F.ATAK.{}".format(from_uid),
                "time": _cot_time(datetime.datetime.now(datetime.timezone.utc)),
                "to": to,
            },
        )
        remarks.text = message
        return event

    def text_message(self, pb, from_id, to_id, portnum):
        record = self._record(from_id)
        message = bytes(pb).decode("utf-8", errors="replace")
        callsign = record.get("long_name") or from_id
        chatroom = self._chatroom_for(to_id)
        from_uid = record.get("uid") or from_id
        # The point comes from the sender's own record, keyed by its node id
        event = self.cot(pb, from_id, to_id, portnum, how="h-g-i-g-o", cot_type="b-t-f", uid=from_uid)
        return self._geochat(event, from_uid, callsign, chatroom, chatroom, chatroom, message)

    def telemetry(self, pb, from_id, to_id, portnum):
        record = self._record(from_id)
        if pb.HasField("device_metrics"):
            metrics = pb.device_metrics
            record["battery"] = metrics.battery_level
            record["voltage"] = metrics.voltage
            record["uptime"] = metrics.uptime_seconds
        elif pb.HasField("environment_metrics"):
            metrics = pb.environment_metrics
            for field in (
                "temperature",
                "relative_humidity",
                "barometric_pressure",
                "gas_resistance",
                "voltage",
                "current",
                "iaq",
            ):
                record[field] = getattr(metrics, field)
        return None

    def atak_plugin(self, pb, from_id, to_id, portnum):
        record = self._record(from_id)

        if pb.HasField("contact"):
            atak_uid = _tak_text(pb, pb.contact.device_callsign)
            record["uid"] = atak_uid
            record["long_name"] = _tak_text(pb, pb.contact.callsign)
            record["short_name"] = atak_uid[-4:]
            record["battery"] = pb.status.battery
            if pb.group.team != 0:
                record["team"] = _team_name(pb.group.team)
            if pb.group.role != 0:
                record["role"] = _role_name(pb.group.role)
            if not self.note_phone_on_mesh(atak_uid, from_id):
                self.insert_or_update_eud(atak_uid, from_id, update_if_exists=True)

        if pb.HasField("status"):
            record["battery"] = pb.status.battery

        if pb.HasField("detail"):
            # A map item from a Raven Mesh phone: published as it is, with the phone as sender
            text = _inflate_detail(pb.detail)
            event = _detail_event(text) if text is not None else None
            if event is None:
                self.logger.warning("Dropped a map item from {}: not one valid CoT event".format(from_id))
            return event

        if pb.HasField("pli"):
            record["last_lat"] = pb.pli.latitude_i * 1e-7
            record["last_lon"] = pb.pli.longitude_i * 1e-7
            record["last_alt"] = pb.pli.altitude
            record["course"] = pb.pli.course or "0.0"
            record["speed"] = pb.pli.speed or "0.0"
            return self.cot(pb, from_id, to_id, portnum)

        if pb.HasField("chat"):
            to = _tak_text(pb, pb.chat.to)
            message = _tak_text(pb, pb.chat.message)
            from_uid = record.get("uid") or from_id
            callsign = record.get("long_name") or from_id
            event = self.cot(pb, from_id, to_id, portnum, how="h-g-i-g-o", cot_type="b-t-f", uid=from_uid)
            recipient = self._tak_device(to)
            if recipient is not None:
                # A direct message: ATAK names the chat after the other side and keys it by its uid
                return self._geochat(event, from_uid, callsign, recipient or to, to, to, message)
            chatroom = to or "All Chat Rooms"
            return self._geochat(event, from_uid, callsign, chatroom, chatroom, chatroom, message)

        return None

    def protobuf_to_cot(self, pb, from_id, to_id, portnum, meshtastic_id=None):
        if portnum == PortNum.MAP_REPORT_APP or (portnum == PortNum.POSITION_APP and pb.latitude_i):
            return self.position(pb, from_id, to_id, portnum)
        if portnum == PortNum.NODEINFO_APP:
            return self.node_info(pb, from_id, to_id, portnum)
        if portnum == PortNum.TEXT_MESSAGE_APP:
            return self.text_message(pb, from_id, to_id, portnum)
        if portnum == PortNum.ATAK_PLUGIN:
            return self.atak_plugin(pb, from_id, to_id, portnum)
        if portnum == PortNum.TELEMETRY_APP:
            return self.telemetry(pb, from_id, to_id, portnum)
        return None

    # ------------------------------------------------------------------ publishing

    def _publish(self, exchange, routing_key, body, ttl=True):
        kwargs = {"properties": self._ttl_properties()} if ttl else {}
        self.rabbit_channel.basic_publish(exchange=exchange, routing_key=routing_key, body=body, **kwargs)

    def _group_keys(self, from_id, portnum, group_key):
        """The Meshtastic group, plus, for an enrolled ATAK phone heard through its radio, its
        account's own groups (else only Meshtastic group members would ever see it)."""
        keys = [group_key]
        if portnum == PortNum.ATAK_PLUGIN:
            for key in self.phone_routes.get(str(from_id), []):
                if key not in keys:
                    keys.append(key)
        return keys

    def _convert_and_publish(self, pb, from_id, to_id, portnum):
        event = self.protobuf_to_cot(pb, from_id, to_id, portnum, from_id)
        if event is None:
            return

        record = self._record(from_id)
        # from_mesh: the CoT parser never sends it back onto the mesh (its _share_with_mesh)
        body = json.dumps(
            {"uid": record.get("uid") or from_id, "cot": ET.tostring(event, encoding="unicode"), "from_mesh": True}
        )
        group_key = "{}.OUT".format(self._config.get("RAVEN_MESHTASTIC_GROUP"))

        try:
            self._publish("firehose", "", body)

            if portnum == PortNum.TEXT_MESSAGE_APP:
                if to_id == "all":
                    self._publish("groups", group_key, body)
                else:
                    for device in list(self.meshtastic_devices.values()):
                        if device.get("uid") and _same_node(device.get("meshtastic_id"), to_id):
                            self._publish("dms", device["uid"], body)
            elif portnum == PortNum.ATAK_PLUGIN and pb.HasField("chat"):
                to = _tak_text(pb, pb.chat.to)
                if self._tak_device(to) is not None:
                    self._publish("dms", to, body)
                else:
                    for key in self._group_keys(from_id, portnum, group_key):
                        self._publish("groups", key, body)
            else:
                for key in self._group_keys(from_id, portnum, group_key):
                    self._publish("groups", key, body)
        except Exception as e:  # noqa: BLE001
            self.logger.error("Failed to publish Meshtastic CoT from {}: {}".format(from_id, e))
