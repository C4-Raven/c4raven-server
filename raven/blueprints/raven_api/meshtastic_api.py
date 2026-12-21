"""
Meshtastic channels: stored from a meshtastic.org share URL or from individual settings, each
with its own share URL, plus the in-memory map of downlink channels (name -> PSK) the Meshtastic
controller decrypts with.

Off unless RAVEN_ENABLE_MESHTASTIC is set: then every route here answers 404. On, reading the
channels is open to administrators and to read-only admins with the "meshtastic" area; creating,
deleting and generating PSKs is for administrators only. Changes are logged by the central admin
action audit hook (raven/audit.py).
"""

import base64
import datetime
import functools
import secrets

import bleach
from flask import Blueprint
from flask import current_app as app
from flask import jsonify, request
from flask_babel import gettext
from flask_security import auth_required, current_user, roles_required
from meshtastic import apponly_pb2, channel_pb2, config_pb2
from meshtastic.protobuf import mqtt_pb2, portnums_pb2
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError

from raven.admin_view import admin_view
from raven.blueprints.raven_api.api import paginate, search
from raven.extensions import db, logger
from raven.models.Meshtastic import MeshtasticChannel

meshtastic_api_blueprint = Blueprint("meshtastic_api_blueprint", __name__)

SHARE_URL_PREFIX = "https://meshtastic.org/e/#"
# nginx's TLS front end for the broker's MQTT listener (setup repo, nginx_configs/rabbitmq)
MQTTS_PORT = 8883


def _error(message, status=400):
    return jsonify({"success": False, "error": message}), status


def meshtastic_enabled() -> bool:
    """RAVEN_ENABLE_MESHTASTIC: the one switch for the Meshtastic page, this API and the MQTT bridge."""
    return bool(app.config.get("RAVEN_ENABLE_MESHTASTIC", False))


def _meshtastic_on(f):
    """404 and nothing else while Meshtastic is turned off on this server."""

    @functools.wraps(f)
    def wrapped(*args, **kwargs):
        if not meshtastic_enabled():
            return _error(gettext("Meshtastic is turned off on this server"), 404)
        return f(*args, **kwargs)

    return wrapped


def downlink_channels() -> dict:
    """RAVEN_MESHTASTIC_DOWNLINK_CHANNELS as a dict (the default config value is a list)."""
    channels = app.config.get("RAVEN_MESHTASTIC_DOWNLINK_CHANNELS")
    if not isinstance(channels, dict):
        channels = {}
        app.config["RAVEN_MESHTASTIC_DOWNLINK_CHANNELS"] = channels
    return channels


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode()


def _channel_set_from_url(url: str):
    encoded = bleach.clean(url.split("#")[-1]) + "=="
    channel_set = apponly_pb2.ChannelSet()
    channel_set.ParseFromString(base64.urlsafe_b64decode(encoded))
    return channel_set


def _channel_set_from_settings(body: dict):
    def value(key):
        # Falsy enum/int/string values are left unset
        return body.get(key) or None

    psk = body.get("psk")
    lora_config = config_pb2.Config.LoRaConfig(
        use_preset=True,
        modem_preset=value("modem_preset"),
        region=value("lora_region"),
        hop_limit=value("lora_hop_limit"),
        tx_enabled=body.get("lora_tx_enabled"),
        tx_power=value("lora_tx_power"),
        sx126x_rx_boosted_gain=body.get("lora_sx126x_rx_boosted_gain"),
    )
    settings = channel_pb2.ChannelSettings(
        psk=base64.urlsafe_b64decode(psk) if psk else b"",
        name=value("name"),
        uplink_enabled=body.get("uplink_enabled"),
        downlink_enabled=body.get("downlink_enabled"),
        module_settings=channel_pb2.ModuleSettings(position_precision=value("position_precision")),
    )
    return apponly_pb2.ChannelSet(settings=[settings], lora_config=lora_config)


@meshtastic_api_blueprint.route("/api/meshtastic/channel", methods=["POST"])
@auth_required()
@_meshtastic_on
@roles_required("administrator")
def create_channel():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        body = {}

    try:
        if body.get("url"):
            channel_set = _channel_set_from_url(str(body["url"]))
        else:
            channel_set = _channel_set_from_settings(body)
    except Exception as e:
        return _error(str(e))

    if not channel_set.settings:
        return _error(gettext("The channel set has no channels"))

    lora = channel_set.lora_config
    url = None
    try:
        for channel in channel_set.settings:
            single = apponly_pb2.ChannelSet()
            single.lora_config.CopyFrom(lora)
            single.settings.append(channel)
            url = SHARE_URL_PREFIX + _b64(single.SerializeToString())
            psk = _b64(channel.psk)

            if channel.downlink_enabled:
                channels = downlink_channels()
                if channel.name not in channels:
                    # The same base64 text the controller loads from the database
                    channels[channel.name] = psk

            row = MeshtasticChannel()
            row.psk = psk
            row.name = channel.name
            row.uplink_enabled = channel.uplink_enabled
            row.downlink_enabled = channel.downlink_enabled
            row.position_precision = channel.module_settings.position_precision
            row.lora_region = int(lora.region)
            row.lora_hop_limit = lora.hop_limit
            row.lora_tx_enabled = lora.tx_enabled
            row.lora_tx_power = lora.tx_power
            row.lora_sx126x_rx_boosted_gain = lora.sx126x_rx_boosted_gain
            row.modem_preset = int(lora.modem_preset)
            row.url = url
            try:
                with db.session.begin_nested():
                    db.session.add(row)
            except IntegrityError:
                # Already stored: its URL is still the answer, and later channels are still saved
                logger.info(f"The Meshtastic channel {channel.name} is already stored")
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        logger.error(f"Failed to save Meshtastic channels: {e}")
        return _error(str(e))

    return jsonify({"success": True, "url": url})


@meshtastic_api_blueprint.route("/api/meshtastic/channel")
@auth_required()
@_meshtastic_on
@admin_view("meshtastic")
def get_channel():
    # A channel's key (PSK) is in its psk field and inside its share URL. Read-only admins see
    # the channels but neither, and cannot search by URL (that would test guesses at the key).
    viewer = not current_user.has_role("administrator")
    query = db.session.query(MeshtasticChannel)
    for field in ("id", "name") if viewer else ("id", "name", "url"):
        query = search(query, MeshtasticChannel, field)
    response = paginate(query, MeshtasticChannel)
    if viewer and getattr(response, "is_json", False):
        data = response.get_json()
        for channel in data.get("results", []):
            channel["psk"] = None
            channel["url"] = ""
        response = jsonify(data)
    return response


@meshtastic_api_blueprint.route("/api/meshtastic/channel", methods=["DELETE"])
@auth_required()
@_meshtastic_on
@roles_required("administrator")
def delete_channel():
    if "url" not in request.args:
        return _error(gettext("Please provide the URL of the channel to delete"))
    url = bleach.clean(request.args.get("url"))

    try:
        channel = db.session.query(MeshtasticChannel).filter_by(url=url).one()
        name = channel.name
        db.session.delete(channel)
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        return _error(str(e))

    downlink_channels().pop(name, None)
    return jsonify({"success": True})


@meshtastic_api_blueprint.route("/api/meshtastic/generate_psk")
@auth_required()
@_meshtastic_on
@roles_required("administrator")
def generate_psk():
    return jsonify({"success": True, "psk": _b64(secrets.token_bytes(32))})


@meshtastic_api_blueprint.route("/api/meshtastic/gateway")
@auth_required()
@_meshtastic_on
@admin_view("meshtastic")
def gateway_settings():
    """What a gateway radio's MQTT module needs to reach this server. The radio signs in with any
    active Raven account; the address is whatever the admin reached the web UI on."""
    return jsonify(
        {
            "success": True,
            "port": MQTTS_PORT,
            "tls": True,
            "root_topic": app.config.get("RAVEN_MESHTASTIC_TOPIC"),
            "json_enabled": False,
        }
    )


def _naive_utc(moment):
    if moment is None:
        return None
    return moment if moment.tzinfo is None else moment.astimezone(datetime.timezone.utc).replace(tzinfo=None)


@meshtastic_api_blueprint.route("/api/meshtastic/phones")
@auth_required()
@_meshtastic_on
@admin_view("meshtastic")
def mesh_phones():
    """ATAK phones paired with a Meshtastic radio (the Raven Mesh plugin): TAK devices of their
    own whose PLI or chat this server has heard over the mesh (euds.mesh_radio_id and mesh_rx_at,
    set by MeshtasticController.note_phone_on_mesh only). "on_mesh": the mesh carries the phone right now
    (no connection of its own, heard in the last MESH_ONLINE_S); "gateway": the radio that
    uplinked it last. Newest first."""
    from raven import radio_link
    from raven.models.EUD import EUD

    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    rows = db.session.execute(
        db.select(EUD).where(
            EUD.federated_from.is_(None),
            EUD.mesh_radio_id.is_not(None),
            or_(EUD.platform.is_(None), EUD.platform != "Meshtastic"),
        )
    ).scalars()
    rows = sorted(rows, key=lambda e: _naive_utc(e.mesh_rx_at) or datetime.datetime.min, reverse=True)[:200]
    gateways = {g: None for g in {e.relayed_by for e in rows if e.relayed_by}}
    if gateways:
        for node in db.session.execute(db.select(EUD).where(EUD.uid.in_(list(gateways)))).scalars():
            gateways[node.uid] = node.callsign
    phones = []
    for eud in rows:
        heard = _naive_utc(eud.mesh_rx_at)
        on_mesh = (
            eud.connection_transport == radio_link.TRANSPORT_MESH
            and heard is not None
            and (now - heard).total_seconds() <= radio_link.MESH_ONLINE_S
        )
        gateway = eud.relayed_by if eud.connection_transport == radio_link.TRANSPORT_MESH else None
        phones.append(
            {
                "uid": eud.uid,
                "callsign": eud.callsign,
                "username": eud.user.username if eud.user else None,
                "radio": "!{:08x}".format(int(eud.mesh_radio_id) & 0xFFFFFFFF),
                "connected": eud.last_status == "Connected" and not on_mesh,
                "on_mesh": on_mesh,
                "gateway": gateway,
                "gateway_name": gateways.get(gateway) if gateway else None,
                "last_heard": heard.replace(tzinfo=datetime.timezone.utc).isoformat() if heard else None,
            }
        )
    return jsonify({"success": True, "phones": phones, "online_s": radio_link.MESH_ONLINE_S})


# ---------------------------------------------------------------- USB gateway relayed by the page
# raven/meshtastic_relay.py. Administrators only: a relay injects mesh traffic into TAK.


def _publish_uplink(messages):
    """(routing_key, body) pairs onto amq.topic, as if the radio had published them over MQTT."""
    import pika

    from raven.radio_probe import _close, _rabbit_connection

    connection = _rabbit_connection(app)
    try:
        channel = connection.channel()
        properties = pika.BasicProperties(expiration=str(app.config.get("RAVEN_RABBITMQ_TTL")))
        for routing_key, body in messages:
            channel.basic_publish(exchange="amq.topic", routing_key=routing_key, body=body, properties=properties)
    finally:
        _close(connection)


def _server_channel_ids():
    """The channel ids (as they appear in MQTT topics) of the channels on this page: the name,
    or the preset's name for a channel left unnamed."""
    from raven import meshtastic_relay

    rows = db.session.execute(db.select(MeshtasticChannel)).scalars().all()
    return {row.name or meshtastic_relay.preset_name(row.modem_preset or 0) for row in rows}


def _radio_name(session):
    from raven import meshtastic_relay

    return meshtastic_relay.node_id(session.node_num) if session.node_num is not None else "radio"


def _log_heard(session, frame):
    """What the gateway radio heard over the air (the API hands the client every packet it
    receives): logged so a missing uplink can be told apart from a packet that never arrived."""
    from raven import meshtastic_relay

    kind = frame.WhichOneof("payload_variant")
    if kind == "log_record":
        record = frame.log_record
        logger.info(
            "Meshtastic USB relay {} radio log: [{}] {} {}".format(
                _radio_name(session), record.level, record.source, record.message.strip()
            )
        )
        return
    if kind in ("rebooted", "clientNotification"):
        logger.warning("Meshtastic USB relay {}: radio says {}: {}".format(
            _radio_name(session), kind, str(getattr(frame, kind)).strip().replace("\n", " ")
        ))
        return
    if kind != "packet" or session.node_num is None:
        return
    packet = frame.packet
    sender = getattr(packet, "from")
    if sender == session.node_num:
        return
    if packet.HasField("decoded"):
        try:
            kind = portnums_pb2.PortNum.Name(packet.decoded.portnum)
        except ValueError:
            kind = str(packet.decoded.portnum)
    else:
        kind = "encrypted (no matching channel key)"
    logger.info(
        "Meshtastic USB relay {}: heard {} from {} on channel {} (via MQTT: {})".format(
            _radio_name(session), kind, meshtastic_relay.node_id(sender), packet.channel, packet.via_mqtt
        )
    )


def _log_downlink(session, b64):
    """What the server hands the radio (one line a frame), to line up with what the radio does."""
    import base64

    from meshtastic.protobuf import mesh_pb2

    try:
        to_radio = mesh_pb2.ToRadio()
        to_radio.ParseFromString(base64.b64decode(b64))
        envelope = mqtt_pb2.ServiceEnvelope()
        envelope.ParseFromString(to_radio.mqttClientProxyMessage.data)
        packet = envelope.packet
        kind = portnums_pb2.PortNum.Name(packet.decoded.portnum) if packet.HasField("decoded") else "encrypted"
        logger.info(
            "Meshtastic USB relay {}: downlink {} from !{:08x} to !{:08x} on {} ({} bytes, hop {})".format(
                _radio_name(session), kind, getattr(packet, "from"), packet.to, envelope.channel_id,
                len(packet.decoded.payload), packet.hop_limit,
            )
        )
    except Exception as e:  # noqa: BLE001
        logger.info("Meshtastic USB relay {}: downlink frame ({})".format(_radio_name(session), e))


def _why_not_uplinked(session, proxy):
    if proxy.WhichOneof("payload_variant") != "data":
        return "JSON or text message"
    if "/2/e/" not in proxy.topic:
        return "not a channel topic"
    envelope = mqtt_pb2.ServiceEnvelope()
    try:
        envelope.ParseFromString(proxy.data)
    except Exception:  # noqa: BLE001
        return "unreadable envelope"
    return "channel {!r} is not one of the radio's bridged channels {}".format(
        envelope.channel_id, sorted(session.channel_ids())
    )


def _relay_status(session):
    return session.status(list(downlink_channels()), _server_channel_ids())


@meshtastic_api_blueprint.route("/api/meshtastic/relay", methods=["POST"])
@auth_required()
@_meshtastic_on
@roles_required("administrator")
def relay_open():
    from raven import meshtastic_relay

    session = meshtastic_relay.hub.open(current_user.id)
    meshtastic_relay.hub.ensure_consumer(app._get_current_object())
    return jsonify(
        {
            "success": True,
            "session": session.id,
            "frames": meshtastic_relay.hello_frames(session),
            "heartbeat": meshtastic_relay.heartbeat_frame(),
            "heartbeat_ms": meshtastic_relay.HEARTBEAT_INTERVAL_MS,
            "poll_ms": meshtastic_relay.POLL_INTERVAL_MS,
        }
    )


@meshtastic_api_blueprint.route("/api/meshtastic/relay/<session_id>", methods=["POST"])
@auth_required()
@_meshtastic_on
@roles_required("administrator")
def relay_exchange(session_id):
    from raven import meshtastic_relay

    session = meshtastic_relay.hub.get(session_id, current_user.id)
    if session is None:
        return _error(gettext("This USB gateway session has ended. Connect the radio again."), 404)
    body = request.get_json(silent=True) or {}
    try:
        frames = meshtastic_relay.decode_frames(body.get("frames", []))
    except meshtastic_relay.RelayError as e:
        return _error(str(e))

    topic = app.config.get("RAVEN_MESHTASTIC_TOPIC") or "raven"
    uplink = []
    for frame in frames:
        _log_heard(session, frame)
        proxy = session.take(frame)
        if proxy is None:
            continue
        try:
            routing_key = session.envelope_routing_key(proxy, topic)
        except meshtastic_relay.RelayError as e:
            session.refused += 1
            logger.warning("Meshtastic USB relay refused a message from {}: {}".format(current_user.username, e))
            continue
        if routing_key is not None:
            uplink.append((routing_key, bytes(proxy.data)))
            logger.info("Meshtastic USB relay {}: uplinked {}".format(_radio_name(session), routing_key))
        else:
            logger.info(
                "Meshtastic USB relay {}: not uplinked ({}), topic {}".format(
                    _radio_name(session), _why_not_uplinked(session, proxy), proxy.topic
                )
            )

    nodedb = []
    if session.nodedb_pending:
        # The radio just finished telling us its config, node list included
        session.nodedb_pending = False
        nodedb = session.nodedb_envelopes(topic)

    if uplink or nodedb:
        try:
            _publish_uplink(uplink + nodedb)
        except Exception as e:  # noqa: BLE001
            logger.error("Meshtastic USB relay could not publish: {}".format(e))
            return _error(gettext("The server's message broker is not reachable"), 503)
        session.uplinked += len(uplink)


    meshtastic_relay.hub.ensure_consumer(app._get_current_object())
    wake = False
    hello = []
    if session.needs_hello:
        # The radio said it restarted: ask for its config again, after waking its serial API
        wake = True
        hello = session.restart_handshake()
    downlink = meshtastic_relay.hub.drain(session)
    for b64 in downlink:
        _log_downlink(session, b64)
    return jsonify(
        {
            "success": True,
            "wake": wake,
            "frames": hello + downlink,
            "status": _relay_status(session),
        }
    )


@meshtastic_api_blueprint.route("/api/meshtastic/relay/<session_id>/hello", methods=["POST"])
@auth_required()
@_meshtastic_on
@roles_required("administrator")
def relay_hello(session_id):
    """The page reopened the radio, or it is waiting out a restart: read the radio again."""
    from raven import meshtastic_relay

    session = meshtastic_relay.hub.get(session_id, current_user.id)
    if session is None:
        return _error(gettext("This USB gateway session has ended. Connect the radio again."), 404)
    return jsonify({"success": True, "frames": session.restart_handshake()})


@meshtastic_api_blueprint.route("/api/meshtastic/relay/<session_id>/setup", methods=["POST"])
@auth_required()
@_meshtastic_on
@roles_required("administrator")
def relay_setup(session_id):
    """Sets the radio up for the relay: MQTT and proxy to client on, MQTT encryption and JSON
    off, Uplink and Downlink on the channels this page bridges. The radio restarts after."""
    from raven import meshtastic_relay

    session = meshtastic_relay.hub.get(session_id, current_user.id)
    if session is None:
        return _error(gettext("This USB gateway session has ended. Connect the radio again."), 404)
    try:
        changes = session.setup(_server_channel_ids())
    except meshtastic_relay.RelayError as e:
        return _error(str(e), 409)
    if changes:
        logger.info("Meshtastic USB relay: {} set up radio {}: {}".format(
            current_user.username, meshtastic_relay.node_id(session.node_num), ", ".join(changes)))
    return jsonify({"success": True, "changes": changes, "restarting": bool(changes)})


@meshtastic_api_blueprint.route("/api/meshtastic/relay/<session_id>", methods=["DELETE"])
@auth_required()
@_meshtastic_on
@roles_required("administrator")
def relay_close(session_id):
    from raven import meshtastic_relay

    meshtastic_relay.hub.close(session_id, current_user.id)
    return jsonify({"success": True})
