"""Meshtastic gateway over USB, relayed by the web page (raven/meshtastic_relay.py and the
/api/meshtastic/relay routes). The page only moves serial frames; the server decodes them, puts
uplinked envelopes on amq.topic as if the radio had published them over MQTT, and hands back the
outgoing envelopes for channels the radio has downlink on."""

import base64

import pytest
from flask_security import hash_password
from meshtastic.protobuf import channel_pb2, config_pb2, mesh_pb2, module_config_pb2, mqtt_pb2

from raven import meshtastic_relay
from raven.extensions import db
from raven.meshtastic_relay import RelayError, RelayHub, RelaySession, decode_frames, preset_name

NODE = 0x1234ABCD
GATEWAY = "!1234abcd"
JSON = {"Accept": "application/json"}


def _b64(message) -> str:
    return base64.b64encode(message.SerializeToString()).decode("ascii")


def _config_frames(config_id, mqtt_enabled=True, proxy=True, encryption=False, downlink=True):
    frames = [
        mesh_pb2.FromRadio(my_info=mesh_pb2.MyNodeInfo(my_node_num=NODE)),
        mesh_pb2.FromRadio(
            node_info=mesh_pb2.NodeInfo(num=NODE, user=mesh_pb2.User(long_name="Hill Top", short_name="HT"))
        ),
        mesh_pb2.FromRadio(
            config=config_pb2.Config(lora=config_pb2.Config.LoRaConfig(modem_preset=config_pb2.Config.LoRaConfig.LONG_FAST))
        ),
        mesh_pb2.FromRadio(
            channel=channel_pb2.Channel(
                index=0,
                role=channel_pb2.Channel.PRIMARY,
                settings=channel_pb2.ChannelSettings(name="", uplink_enabled=True, downlink_enabled=downlink),
            )
        ),
        mesh_pb2.FromRadio(
            channel=channel_pb2.Channel(
                index=1,
                role=channel_pb2.Channel.SECONDARY,
                settings=channel_pb2.ChannelSettings(name="Ops", uplink_enabled=True, downlink_enabled=False),
            )
        ),
        mesh_pb2.FromRadio(
            moduleConfig=module_config_pb2.ModuleConfig(
                mqtt=module_config_pb2.ModuleConfig.MQTTConfig(
                    enabled=mqtt_enabled,
                    proxy_to_client_enabled=proxy,
                    encryption_enabled=encryption,
                    address="127.0.0.1",
                )
            )
        ),
        mesh_pb2.FromRadio(config_complete_id=config_id),
    ]
    return frames


def _envelope(channel_id="LongFast", gateway_id=GATEWAY, sender=0x0BADF00D):
    envelope = mqtt_pb2.ServiceEnvelope(channel_id=channel_id, gateway_id=gateway_id)
    setattr(envelope.packet, "from", sender)
    envelope.packet.to = 0xFFFFFFFF
    envelope.packet.decoded.portnum = 1
    envelope.packet.decoded.payload = b"hello"
    return envelope


def _proxy_frame(envelope, topic=None):
    topic = topic or "msh/2/e/{}/{}".format(envelope.channel_id, envelope.gateway_id)
    return mesh_pb2.FromRadio(
        mqttClientProxyMessage=mesh_pb2.MqttClientProxyMessage(topic=topic, data=envelope.SerializeToString())
    )


def _ready_session():
    session = RelaySession(user_id=1)
    for frame in _config_frames(session.config_id):
        session.take(frame)
    return session


# ----------------------------------------------------------------------- session logic


def test_preset_names_follow_the_firmware():
    assert preset_name(config_pb2.Config.LoRaConfig.LONG_FAST) == "LongFast"
    assert preset_name(config_pb2.Config.LoRaConfig.VERY_LONG_SLOW) == "VLongSlow"
    assert preset_name(config_pb2.Config.LoRaConfig.LONG_MODERATE) == "LongMod"


def test_session_learns_the_radio_from_its_config():
    session = _ready_session()
    status = session.status(["LongFast"])
    assert status["ready"] is True
    assert status["node_id"] == GATEWAY
    assert status["long_name"] == "Hill Top"
    assert status["channels"] == [
        {"index": 0, "name": "LongFast", "uplink": True, "downlink": True},
        {"index": 1, "name": "Ops", "uplink": True, "downlink": False},
    ]
    assert status["problems"] == []


def test_config_complete_must_answer_our_own_request():
    session = RelaySession(user_id=1)
    session.take(mesh_pb2.FromRadio(config_complete_id=session.config_id + 1))
    assert session.config_complete is False


def test_problems_explain_a_misconfigured_radio():
    session = RelaySession(user_id=1)
    for frame in _config_frames(session.config_id, mqtt_enabled=False, proxy=False, encryption=True, downlink=False):
        session.take(frame)
    problems = session.problems(["Elsewhere"])
    assert set(problems) == {"mqtt_off", "proxy_off", "encryption_on", "no_matching_downlink"}


def test_uplink_routing_key_comes_from_the_envelope_not_the_topic():
    session = _ready_session()
    proxy = session.take(_proxy_frame(_envelope(), topic="raven/2/e/LongFast/outgoing"))
    assert session.envelope_routing_key(proxy, "raven") == "raven.2.e.LongFast.!1234abcd"


@pytest.mark.parametrize(
    "envelope",
    [
        _envelope(channel_id="Long.Fast"),  # a separator in the channel id
        _envelope(channel_id="#"),
        _envelope(channel_id="PKI"),
        _envelope(channel_id="Unknown"),  # not a channel this radio has
    ],
)
def test_uplink_ignores_channels_it_cannot_route(envelope):
    session = _ready_session()
    proxy = session.take(_proxy_frame(envelope))
    assert session.envelope_routing_key(proxy, "raven") is None


@pytest.mark.parametrize("gateway_id", ["!deadbeef", "outgoing", "!1234ABCD.x", ""])
def test_uplink_refuses_envelopes_from_another_gateway(gateway_id):
    session = _ready_session()
    proxy = session.take(_proxy_frame(_envelope(gateway_id=gateway_id)))
    with pytest.raises(RelayError):
        session.envelope_routing_key(proxy, "raven")


def test_uplink_skips_json_and_map_messages():
    session = _ready_session()
    text = mesh_pb2.FromRadio(mqttClientProxyMessage=mesh_pb2.MqttClientProxyMessage(topic="msh/2/json/x/!1", text="{}"))
    assert session.envelope_routing_key(session.take(text), "raven") is None
    envelope = _envelope()
    the_map = _proxy_frame(envelope, topic="msh/2/map/")
    assert session.envelope_routing_key(session.take(the_map), "raven") is None


def test_downlink_only_after_config_and_only_on_downlink_channels():
    session = RelaySession(user_id=1)
    assert session.queue_downlink("LongFast", b"x") is False  # handshake not done
    for frame in _config_frames(session.config_id):
        session.take(frame)
    assert session.queue_downlink("Ops", b"x") is False  # downlink off on the radio
    assert session.queue_downlink("LongFast", b"envelope") is True
    to_radio = mesh_pb2.ToRadio()
    to_radio.ParseFromString(base64.b64decode(session.downlink[0]))
    assert to_radio.mqttClientProxyMessage.topic == "raven/2/e/LongFast/outgoing"
    assert to_radio.mqttClientProxyMessage.data == b"envelope"


def test_reboot_pauses_downlink_until_config_again():
    session = _ready_session()
    session.take(mesh_pb2.FromRadio(rebooted=True))
    assert session.queue_downlink("LongFast", b"x") is False


def test_hub_delivers_outgoing_envelopes_to_matching_sessions():
    hub = RelayHub()
    a = hub.open(1)
    for frame in _config_frames(a.config_id):
        a.take(frame)
    b = hub.open(2)  # never finished its handshake
    assert hub.deliver("raven.2.e.LongFast.outgoing", b"env") == 1
    assert hub.deliver("raven.2.e.LongFast.!abcdef12", b"env") == 0  # uplink, not outgoing
    assert hub.deliver("raven.2.e.Ops.outgoing", b"env") == 0
    assert len(hub.drain(a)) == 1 and a.downlinked == 1
    assert hub.drain(b) == []


def test_hub_sessions_belong_to_their_user_and_expire(monkeypatch):
    hub = RelayHub()
    session = hub.open(1)
    assert hub.get(session.id, 2) is None
    assert hub.get(session.id, 1) is session
    assert hub.close(session.id, 2) is False
    monkeypatch.setattr(meshtastic_relay.time, "monotonic", lambda: session.last_seen + 3600)
    assert hub.get(session.id, 1) is None


def test_hub_caps_sessions_per_user():
    hub = RelayHub()
    first = hub.open(1)
    for _ in range(meshtastic_relay.MAX_SESSIONS_PER_USER):
        hub.open(1)
    assert hub.get(first.id, 1) is None


def test_decode_frames_rejects_garbage():
    with pytest.raises(RelayError):
        decode_frames("x")
    with pytest.raises(RelayError):
        decode_frames(["not base64!"])
    with pytest.raises(RelayError):
        decode_frames(["A" * 2000])
    with pytest.raises(RelayError):
        decode_frames(["AA=="] * (meshtastic_relay.MAX_FRAMES_PER_CALL + 1))


# ----------------------------------------------------------------------- API


@pytest.fixture
def mesh_on(app, monkeypatch):
    original = app.config.get("RAVEN_ENABLE_MESHTASTIC")
    app.config["RAVEN_ENABLE_MESHTASTIC"] = True
    original_channels = app.config.get("RAVEN_MESHTASTIC_DOWNLINK_CHANNELS")
    app.config["RAVEN_MESHTASTIC_DOWNLINK_CHANNELS"] = {"LongFast": "AQ=="}
    hub = RelayHub()
    monkeypatch.setattr(meshtastic_relay, "hub", hub)
    monkeypatch.setattr(RelayHub, "ensure_consumer", lambda self, app: None)
    published = []
    from raven.blueprints.raven_api import meshtastic_api

    monkeypatch.setattr(meshtastic_api, "_publish_uplink", lambda messages: published.extend(messages))
    yield {"hub": hub, "published": published}
    app.config["RAVEN_ENABLE_MESHTASTIC"] = original
    app.config["RAVEN_MESHTASTIC_DOWNLINK_CHANNELS"] = original_channels


@pytest.fixture
def relay_users(app):
    with app.app_context():
        ds = app.security.datastore
        for role in ("administrator", "user", "admin_viewer"):
            ds.find_or_create_role(role)
        ds.create_user(username="relayroot", password=hash_password("RootPass1!"), roles=["administrator"])
        ds.create_user(username="relayroot2", password=hash_password("RootPass2!"), roles=["administrator"])
        ds.create_user(username="relayplain", password=hash_password("PlainPass1!"), roles=["user"])
        db.session.commit()


def _login(app, username, password):
    client = app.test_client()
    token = client.get("/api/login", json={}).json["response"]["csrf_token"]
    r = client.post("/api/login", json={"username": username, "password": password}, headers={"X-CSRFToken": token})
    assert r.status_code == 200, r.get_data(as_text=True)
    headers = {**JSON, "X-CSRFToken": token}
    return client, headers


def _mesh_traffic(mesh_on):
    """What the relay published as mesh packets, without its node-list import."""
    return [(key, body) for key, body in mesh_on["published"] if ".2.nodedb." not in key]


def test_relay_end_to_end(app, relay_users, mesh_on):
    client, headers = _login(app, "relayroot", "RootPass1!")
    opened = client.post("/api/meshtastic/relay", json={}, headers=headers)
    assert opened.status_code == 200, opened.get_data(as_text=True)
    sid = opened.json["session"]
    hello = mesh_pb2.ToRadio()
    hello.ParseFromString(base64.b64decode(opened.json["frames"][0]))
    session = mesh_on["hub"].get(sid, session_user_id(app, "relayroot"))
    assert hello.want_config_id == session.config_id

    frames = [_b64(f) for f in _config_frames(session.config_id)] + [_b64(_proxy_frame(_envelope()))]
    r = client.post(f"/api/meshtastic/relay/{sid}", json={"frames": frames}, headers=headers)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.json["status"]["ready"] is True
    assert r.json["status"]["uplinked"] == 1
    # the uplinked packet, plus the radio's node list (routing key "nodedb", never re-broadcast)
    assert _mesh_traffic(mesh_on) == [("raven.2.e.LongFast.!1234abcd", _envelope().SerializeToString())]
    assert all(key.startswith("raven.2.nodedb.") for key, _ in mesh_on["published"] if ".2.e." not in key)

    mesh_on["hub"].deliver("raven.2.e.LongFast.outgoing", b"down")
    r = client.post(f"/api/meshtastic/relay/{sid}", json={"frames": []}, headers=headers)
    assert len(r.json["frames"]) == 1

    # Another administrator can't use or close this session
    other, other_headers = _login(app, "relayroot2", "RootPass2!")
    assert other.post(f"/api/meshtastic/relay/{sid}", json={"frames": []}, headers=other_headers).status_code == 404

    assert client.delete(f"/api/meshtastic/relay/{sid}", headers=headers).status_code == 200
    assert client.post(f"/api/meshtastic/relay/{sid}", json={"frames": []}, headers=headers).status_code == 404


def session_user_id(app, username):
    with app.app_context():
        return app.security.datastore.find_user(username=username).id


def test_relay_refuses_another_radios_envelope(app, relay_users, mesh_on):
    client, headers = _login(app, "relayroot", "RootPass1!")
    sid = client.post("/api/meshtastic/relay", json={}, headers=headers).json["session"]
    session = mesh_on["hub"].get(sid, session_user_id(app, "relayroot"))
    frames = [_b64(f) for f in _config_frames(session.config_id)]
    frames.append(_b64(_proxy_frame(_envelope(gateway_id="!deadbeef"))))
    r = client.post(f"/api/meshtastic/relay/{sid}", json={"frames": frames}, headers=headers)
    assert r.status_code == 200
    assert r.json["status"]["refused"] == 1
    assert _mesh_traffic(mesh_on) == []


def test_relay_bad_frames_are_400(app, relay_users, mesh_on):
    client, headers = _login(app, "relayroot", "RootPass1!")
    sid = client.post("/api/meshtastic/relay", json={}, headers=headers).json["session"]
    r = client.post(f"/api/meshtastic/relay/{sid}", json={"frames": ["%%%"]}, headers=headers)
    assert r.status_code == 400


def test_relay_is_for_administrators_only(app, relay_users, mesh_on):
    client, headers = _login(app, "relayplain", "PlainPass1!")
    assert client.post("/api/meshtastic/relay", json={}, headers=headers).status_code == 403
    assert client.post("/api/meshtastic/relay/x", json={"frames": []}, headers=headers).status_code == 403


def test_relay_exchange_is_not_audited_but_open_is():
    from raven.audit import ADMIN_ACTION_LABELS, ADMIN_SKIPPED_VIEWS

    assert "relay_exchange" in ADMIN_SKIPPED_VIEWS
    assert "relay_open" in ADMIN_ACTION_LABELS and "relay_close" in ADMIN_ACTION_LABELS


# ----------------------------------------------------------------------- setting the radio up

from meshtastic.protobuf import admin_pb2, portnums_pb2  # noqa: E402

from raven.models.Meshtastic import MeshtasticChannel  # noqa: E402

PSK = b"\x01" * 32


def _radio_needing_setup():
    """A radio with MQTT off, encryption on, a keyed "Ops" channel without uplink or downlink, and
    an address and root topic of its own."""
    session = RelaySession(user_id=1)
    frames = _config_frames(session.config_id, mqtt_enabled=False, proxy=False, encryption=True)
    for frame in frames:
        if frame.WhichOneof("payload_variant") == "channel" and frame.channel.index == 1:
            frame.channel.settings.psk = PSK
            frame.channel.settings.uplink_enabled = False
        if frame.WhichOneof("payload_variant") == "moduleConfig":
            frame.moduleConfig.mqtt.address = "broker.example"
            frame.moduleConfig.mqtt.root = "msh/AU"
            frame.moduleConfig.mqtt.json_enabled = True
        session.take(frame)
    return session


def _admin_messages(session):
    messages = []
    for frame in session.downlink:
        to_radio = mesh_pb2.ToRadio()
        to_radio.ParseFromString(base64.b64decode(frame))
        packet = to_radio.packet
        assert packet.to == NODE
        assert packet.decoded.portnum == portnums_pb2.PortNum.ADMIN_APP
        admin = admin_pb2.AdminMessage()
        admin.ParseFromString(packet.decoded.payload)
        messages.append(admin)
    return messages


def test_setup_is_one_transaction_that_keeps_everything_else():
    session = _radio_needing_setup()
    changes = session.setup({"Ops"})
    assert changes == ["mqtt_on", "proxy_on", "encryption_off", "json_off", "address_local", "channel:Ops"]
    messages = _admin_messages(session)
    kinds = [m.WhichOneof("payload_variant") for m in messages]
    assert kinds == ["begin_edit_settings", "set_module_config", "set_channel", "commit_edit_settings"]

    mqtt = messages[1].set_module_config.mqtt
    assert (mqtt.enabled, mqtt.proxy_to_client_enabled, mqtt.encryption_enabled, mqtt.json_enabled) == (
        True, True, False, False)
    # A private address, so the firmware uplinks every radio (not only "OK to MQTT" ones)
    assert mqtt.address == "127.0.0.1"
    # Left as the radio had it
    assert mqtt.root == "msh/AU"

    channel = messages[2].set_channel
    assert channel.index == 1 and channel.role == channel_pb2.Channel.SECONDARY
    assert channel.settings.name == "Ops" and channel.settings.psk == PSK
    assert channel.settings.uplink_enabled and channel.settings.downlink_enabled


def test_setup_touches_only_channels_this_server_bridges():
    session = _radio_needing_setup()
    session.setup(set())  # The page has no channels: LongFast and Ops are left alone
    kinds = [m.WhichOneof("payload_variant") for m in _admin_messages(session)]
    assert "set_channel" not in kinds

    # An unnamed channel matches by its preset's name
    session = _ready_session()
    session.channel_protos[0].settings.downlink_enabled = False
    assert session.setup({"LongFast"}) == ["channel:LongFast"]


def test_setup_does_nothing_on_a_radio_already_right():
    session = _ready_session()
    assert session.setup({"LongFast"}) == []
    assert list(session.downlink) == []
    assert session.status([], {"LongFast"})["fixable"] == []


def test_setup_waits_for_config_and_respects_managed_mode():
    session = RelaySession(user_id=1)
    with pytest.raises(RelayError):
        session.setup({"LongFast"})
    session = _radio_needing_setup()
    session.take(mesh_pb2.FromRadio(config=config_pb2.Config(security=config_pb2.Config.SecurityConfig(is_managed=True))))
    with pytest.raises(RelayError):
        session.setup({"Ops"})
    assert "managed" in session.status([], {"Ops"})["problems"]
    assert session.status([], {"Ops"})["fixable"] == []


def test_status_says_what_setup_would_fix():
    status = _radio_needing_setup().status(["Ops"], {"Ops"})
    assert status["fixable"] == ["mqtt_on", "proxy_on", "encryption_off", "json_off", "address_local", "channel:Ops"]
    assert status["matching_channels"] == 1


def test_restart_handshake_asks_again_with_a_new_id():
    session = _ready_session()
    old = session.config_id
    session.take(mesh_pb2.FromRadio(rebooted=True))
    assert session.needs_hello
    frames = session.restart_handshake()
    to_radio = mesh_pb2.ToRadio()
    to_radio.ParseFromString(base64.b64decode(frames[0]))
    assert to_radio.want_config_id == session.config_id != old
    assert not session.config_complete and not session.needs_hello and session.channel_protos == {}


@pytest.fixture
def ops_channel(app):
    with app.app_context():
        row = MeshtasticChannel(name="Ops", psk="AQ==", uplink_enabled=True, downlink_enabled=True,
                                url="https://meshtastic.org/e/#relay-ops")
        db.session.add(row)
        db.session.commit()
        row_id = row.id
    yield
    with app.app_context():
        db.session.delete(db.session.get(MeshtasticChannel, row_id))
        db.session.commit()


def test_relay_setup_and_rehello_end_to_end(app, relay_users, mesh_on, ops_channel):
    client, headers = _login(app, "relayroot", "RootPass1!")
    sid = client.post("/api/meshtastic/relay", json={}, headers=headers).json["session"]

    # Before the radio's settings are read: refused
    assert client.post(f"/api/meshtastic/relay/{sid}/setup", json={}, headers=headers).status_code == 409

    session = mesh_on["hub"].get(sid, session_user_id(app, "relayroot"))
    frames = []
    for f in _config_frames(session.config_id, mqtt_enabled=False, proxy=False, encryption=True):
        frames.append(_b64(f))
    r = client.post(f"/api/meshtastic/relay/{sid}", json={"frames": frames}, headers=headers)
    assert "channel:Ops" in r.json["status"]["fixable"]

    r = client.post(f"/api/meshtastic/relay/{sid}/setup", json={}, headers=headers)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.json["restarting"] is True
    r = client.post(f"/api/meshtastic/relay/{sid}", json={"frames": []}, headers=headers)
    assert len(r.json["frames"]) == 4  # begin, mqtt, channel, commit

    # The radio says it restarted: the next exchange wakes it and asks for its config again
    r = client.post(f"/api/meshtastic/relay/{sid}", json={"frames": [_b64(mesh_pb2.FromRadio(rebooted=True))]},
                    headers=headers)
    assert r.json["wake"] is True
    to_radio = mesh_pb2.ToRadio()
    to_radio.ParseFromString(base64.b64decode(r.json["frames"][0]))
    assert to_radio.want_config_id == session.config_id

    r = client.post(f"/api/meshtastic/relay/{sid}/hello", json={}, headers=headers)
    assert r.status_code == 200 and len(r.json["frames"]) == 1


def test_relay_setup_is_audited_and_hello_is_not():
    from raven.audit import ADMIN_ACTION_LABELS, ADMIN_SKIPPED_VIEWS

    assert "relay_setup" in ADMIN_ACTION_LABELS
    assert "relay_hello" in ADMIN_SKIPPED_VIEWS


def test_a_radio_refusing_a_request_is_noted():
    session = _ready_session()
    packet = mesh_pb2.MeshPacket()
    packet.decoded.portnum = portnums_pb2.PortNum.ROUTING_APP
    packet.decoded.payload = mesh_pb2.Routing(error_reason=mesh_pb2.Routing.ADMIN_BAD_SESSION_KEY).SerializeToString()
    session.take(mesh_pb2.FromRadio(packet=packet))
    assert session.last_radio_error == "ADMIN_BAD_SESSION_KEY"


# ----------------------------------------------------------------------- the radio's node list

NOW = 1_800_000_000


def _node(num, name, last_heard=NOW - 60, position=True, via_mqtt=False):
    info = mesh_pb2.NodeInfo(num=num, user=mesh_pb2.User(long_name=name, short_name=name[:4]), last_heard=last_heard,
                             via_mqtt=via_mqtt)
    if position:
        info.position.latitude_i = -270000000
        info.position.longitude_i = 1530000000
    return info


def test_node_list_becomes_envelopes_for_recent_nodes_only():
    session = RelaySession(user_id=1)
    frames = _config_frames(session.config_id)
    complete = frames.pop()
    frames += [
        mesh_pb2.FromRadio(node_info=_node(NODE, "Hill Top", last_heard=0)),  # its own: always
        mesh_pb2.FromRadio(node_info=_node(0x0BADF00D, "Walker")),
        mesh_pb2.FromRadio(node_info=_node(0x0BADF00E, "Old", last_heard=NOW - 3 * 3600)),
        mesh_pb2.FromRadio(node_info=_node(0x0BADF00F, "Internet", via_mqtt=True)),
        mesh_pb2.FromRadio(node_info=_node(0x0BADF010, "No GPS", position=False)),
        complete,
    ]
    for frame in frames:
        session.take(frame)
    assert session.nodedb_pending

    out = session.nodedb_envelopes("raven", now=NOW)
    seen = []
    for key, body in out:
        assert key == "raven.2.nodedb.LongFast.!1234abcd"
        envelope = mqtt_pb2.ServiceEnvelope()
        envelope.ParseFromString(body)
        packet = envelope.packet
        assert envelope.gateway_id == GATEWAY and envelope.channel_id == "LongFast"
        assert packet.to == 0xFFFFFFFF and packet.HasField("decoded")
        seen.append((getattr(packet, "from"), packet.decoded.portnum))
    nodeinfo, position = portnums_pb2.PortNum.NODEINFO_APP, portnums_pb2.PortNum.POSITION_APP
    assert seen == [(NODE, nodeinfo), (NODE, position), (0x0BADF00D, nodeinfo), (0x0BADF00D, position),
                    (0x0BADF010, nodeinfo)]
    assert session.nodes_imported == 3

    user = mesh_pb2.User()
    envelope = mqtt_pb2.ServiceEnvelope()
    envelope.ParseFromString(out[0][1])
    user.ParseFromString(envelope.packet.decoded.payload)
    assert user.long_name == "Hill Top" and user.id == GATEWAY


def test_relay_passes_the_node_list_on_once(app, relay_users, mesh_on):
    client, headers = _login(app, "relayroot", "RootPass1!")
    sid = client.post("/api/meshtastic/relay", json={}, headers=headers).json["session"]
    session = mesh_on["hub"].get(sid, session_user_id(app, "relayroot"))
    frames = _config_frames(session.config_id)
    complete = frames.pop()
    frames += [mesh_pb2.FromRadio(node_info=_node(0x0BADF00D, "Walker", last_heard=int(__import__("time").time()))),
               complete]
    r = client.post(f"/api/meshtastic/relay/{sid}", json={"frames": [_b64(f) for f in frames]}, headers=headers)
    assert r.status_code == 200
    keys = [key for key, _body in mesh_on["published"]]
    assert keys and all(k == "raven.2.nodedb.LongFast.!1234abcd" for k in keys)
    assert r.json["status"]["uplinked"] == 0 and r.json["status"]["nodes_imported"] == 2
    client.post(f"/api/meshtastic/relay/{sid}", json={"frames": []}, headers=headers)
    assert len(mesh_on["published"]) == len(keys)


def test_controller_never_rebroadcasts_a_node_list(app):
    from raven.controllers.meshtastic_controller import MeshtasticController

    controller = MeshtasticController.__new__(MeshtasticController)
    controller.meshtastic_devices = {}
    controller.node_names = {}
    controller.rabbit_channel = None
    controller.logger = __import__("logging").getLogger("test")
    handled, rebroadcast = [], []
    controller._convert_and_publish = lambda pb, f, t, p: handled.append((f, p))
    controller._rebroadcast = lambda *a: rebroadcast.append(a)
    session = _ready_session()
    session.nodes[NODE] = _node(NODE, "Hill Top")
    [(key, body), _position] = session.nodedb_envelopes("raven", now=NOW)
    deliver = type("D", (), {"routing_key": key})()
    controller.on_message(None, deliver, None, body)
    assert handled and handled[0][1] == portnums_pb2.PortNum.NODEINFO_APP
    assert rebroadcast == []

    # Ordinary uplink is still re-broadcast to the other downlink channels
    deliver = type("D", (), {"routing_key": "raven.2.e.LongFast.!1234abcd"})()
    controller.on_message(None, deliver, None, body)
    assert len(rebroadcast) == 1


def test_relay_logs_what_the_radio_heard_and_why_it_was_not_uplinked(caplog):
    import logging

    from meshtastic.protobuf import mqtt_pb2

    from raven.blueprints.raven_api import meshtastic_api

    session = _ready_session()
    heard = mesh_pb2.FromRadio()
    setattr(heard.packet, "from", 0x9C8DF872)
    heard.packet.channel = 0
    heard.packet.decoded.portnum = portnums_pb2.PortNum.ATAK_PLUGIN
    other = mqtt_pb2.ServiceEnvelope(channel_id="Elsewhere", gateway_id="!1234abcd")
    proxy = mesh_pb2.MqttClientProxyMessage(topic="msh/2/e/Elsewhere/!1234abcd", data=other.SerializeToString())
    with caplog.at_level(logging.INFO):
        meshtastic_api._log_heard(session, heard)
        reason = meshtastic_api._why_not_uplinked(session, proxy)
    assert "heard ATAK_PLUGIN from !9c8df872 on channel 0" in caplog.text
    assert "'Elsewhere' is not one of the radio's bridged channels" in reason


def test_relay_logs_the_radio_log_and_what_it_was_sent(caplog):
    import logging

    from meshtastic.protobuf import mqtt_pb2

    from raven.blueprints.raven_api import meshtastic_api

    session = _ready_session()
    log = mesh_pb2.FromRadio()
    log.log_record.message = "Rebooting in 5s"
    log.log_record.source = "Router"
    envelope = mqtt_pb2.ServiceEnvelope(channel_id="TAK", gateway_id="Raven")
    setattr(envelope.packet, "from", 0x7F1FD45F)
    envelope.packet.to = 0xFFFFFFFF
    envelope.packet.hop_limit = 3
    envelope.packet.decoded.portnum = portnums_pb2.PortNum.ATAK_PLUGIN
    envelope.packet.decoded.payload = b"x" * 10
    to_radio = mesh_pb2.ToRadio()
    to_radio.mqttClientProxyMessage.topic = "raven/2/e/TAK/outgoing"
    to_radio.mqttClientProxyMessage.data = envelope.SerializeToString()
    with caplog.at_level(logging.INFO):
        meshtastic_api._log_heard(session, log)
        meshtastic_api._log_downlink(session, meshtastic_relay.to_radio_b64(to_radio))
    assert "radio log: [0] Router Rebooting in 5s" in caplog.text
    assert "downlink ATAK_PLUGIN from !7f1fd45f to !ffffffff on TAK (10 bytes, hop 3)" in caplog.text
