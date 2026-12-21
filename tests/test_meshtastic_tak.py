"""ATAK traffic over Meshtastic (TAKPacket, portnum ATAK_PLUGIN): the radio firmware unishox2-
compresses the text fields for LoRa, so they must survive as bytes; an ATAK phone heard over the
mesh keeps its own euds row and is recorded as carried by the mesh; its traffic isn't echoed
back onto the mesh."""

import types
from unittest import mock

import unishox2

from raven import radio_link
from raven.controllers import meshtastic_controller as mc
from raven.cot_parser import cot_parser
from raven.extensions import db
from raven.models.EUD import EUD
from raven.proto import atak_pb2


def _compressed(text):
    return unishox2.compress(text)[0]


# --- the packet itself -----------------------------------------------------------------------


def test_compressed_chat_with_recipient_round_trips():
    packet = atak_pb2.TAKPacket(is_compressed=True)
    packet.contact.callsign = _compressed("RAVEN-1")
    packet.contact.device_callsign = _compressed("ANDROID-0123456789abcdef")
    packet.chat.message = _compressed("moving to the north gate")
    packet.chat.to = _compressed("All Chat Rooms")
    packet.chat.to_callsign = _compressed("All Chat Rooms")
    assert not all(_is_utf8(v) for v in (packet.chat.to, packet.contact.callsign))

    parsed = atak_pb2.TAKPacket()
    parsed.ParseFromString(packet.SerializeToString())
    assert mc._tak_text(parsed, parsed.chat.to) == "All Chat Rooms"
    assert mc._tak_text(parsed, parsed.chat.to_callsign) == "All Chat Rooms"
    assert mc._tak_text(parsed, parsed.chat.message) == "moving to the north gate"
    assert mc._tak_text(parsed, parsed.contact.device_callsign) == "ANDROID-0123456789abcdef"


def test_uncompressed_packet_text_is_plain_utf8():
    packet = atak_pb2.TAKPacket(is_compressed=False)
    packet.contact.callsign = "Écho-2".encode()
    packet.chat.to = b"ANDROID-1"
    parsed = atak_pb2.TAKPacket()
    parsed.ParseFromString(packet.SerializeToString())
    assert mc._tak_text(parsed, parsed.contact.callsign) == "Écho-2"
    assert mc._tak_text(parsed, parsed.chat.to) == "ANDROID-1"


def test_detail_payload_is_part_of_the_oneof():
    packet = atak_pb2.TAKPacket(detail=b"<detail/>")
    assert packet.WhichOneof("payload_variant") == "detail"


def test_gateway_uid_matches_how_nodes_are_stored():
    assert mc._gateway_uid("!00ab12cd") == "00ab12cd"
    assert mc._gateway_uid("!ab12cd") == "00ab12cd"
    assert mc._gateway_uid("") is None
    assert mc._gateway_uid(None) is None


def _is_utf8(data):
    try:
        bytes(data).decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


# --- a phone heard over the mesh --------------------------------------------------------------


def _controller(app, gateway="a1b2c3d4"):
    controller = mc.MeshtasticController.__new__(mc.MeshtasticController)
    controller.context = app.app_context()
    controller.db = db
    controller.logger = mock.Mock()
    controller.socketio = mock.Mock()
    controller.gateway_uid = gateway
    controller.meshtastic_devices = {}
    controller.phone_routes = {}
    return controller


def _phone(app, **values):
    with app.app_context():
        values.setdefault("meshtastic_id", 0x1234)
        eud = EUD(uid="ANDROID-phone", callsign="ALPHA", platform="ATAK-CIV", os="34", **values)
        db.session.add(eud)
        db.session.commit()


def _row(app):
    with app.app_context():
        eud = db.session.execute(db.select(EUD).where(EUD.uid == "ANDROID-phone")).scalar_one()
        db.session.expunge(eud)
        return eud


def test_phone_without_lte_is_carried_by_the_mesh(app):
    _phone(app, last_status="Disconnected", connection_transport="tls")
    controller = _controller(app)
    assert controller.note_phone_on_mesh("ANDROID-phone", "0badf00d") is True

    eud = _row(app)
    assert (eud.platform, eud.callsign, eud.os) == ("ATAK-CIV", "ALPHA", "34")  # its own row, untouched
    assert eud.mesh_radio_id == 0x0BADF00D
    assert eud.meshtastic_id == 0x1234  # the one its own connection got, kept
    assert eud.last_rx_at is None  # offline chat's "its connection was live": untouched
    assert eud.connection_transport == radio_link.TRANSPORT_MESH
    assert eud.relayed_by == "a1b2c3d4"
    assert eud.mesh_rx_at is not None and eud.last_event_time is not None
    assert radio_link.via_radio(eud, {}) == {"reason": "meshtastic", "detail": "a1b2c3d4"}
    controller.socketio.emit.assert_called_once()

    # heard again: no second announcement
    controller.note_phone_on_mesh("ANDROID-phone", "0badf00d")
    controller.socketio.emit.assert_called_once()


def test_phone_connected_directly_stays_on_its_connection(app):
    _phone(app, last_status="Connected", connection_transport="tls")
    assert _controller(app).note_phone_on_mesh("ANDROID-phone", "0badf00d") is True
    eud = _row(app)
    assert eud.connection_transport == "tls"
    assert eud.relayed_by is None
    assert eud.mesh_radio_id == 0x0BADF00D
    assert eud.meshtastic_id == 0x1234
    assert eud.mesh_rx_at is not None


def test_unknown_device_and_meshtastic_nodes_are_left_to_insert(app):
    controller = _controller(app)
    assert controller.note_phone_on_mesh("ANDROID-new", "0badf00d") is False
    with app.app_context():
        db.session.add(EUD(uid="0badf00d", callsign="NODE", platform="Meshtastic"))
        db.session.commit()
    assert controller.note_phone_on_mesh("0badf00d", "0badf00d") is False


def test_contact_packet_never_rewrites_a_phone_row(app):
    _phone(app, last_status="Disconnected", connection_transport="tls")
    controller = _controller(app)
    controller.insert_or_update_eud = mock.Mock()
    packet = atak_pb2.TAKPacket(is_compressed=True)
    packet.contact.callsign = _compressed("ALPHA")
    packet.contact.device_callsign = _compressed("ANDROID-phone")
    packet.pli.latitude_i = int(-27.47 * 1e7)
    packet.pli.longitude_i = int(153.02 * 1e7)

    event = controller.atak_plugin(packet, "0badf00d", "all", mc.PortNum.ATAK_PLUGIN)

    controller.insert_or_update_eud.assert_not_called()
    assert event.get("uid") == "ANDROID-phone"
    assert float(event.find("point").get("lat")) == -27.47
    assert _row(app).connection_transport == radio_link.TRANSPORT_MESH


def test_mesh_chat_decodes_compressed_recipient(app):
    controller = _controller(app)
    controller.insert_or_update_eud = mock.Mock()
    packet = atak_pb2.TAKPacket(is_compressed=True)
    packet.contact.callsign = _compressed("BRAVO")
    packet.contact.device_callsign = _compressed("ANDROID-bravo")
    controller.atak_plugin(packet, "0badf00d", "all", mc.PortNum.ATAK_PLUGIN)

    chat = atak_pb2.TAKPacket(is_compressed=True)
    chat.chat.message = _compressed("hello")
    chat.chat.to = _compressed("All Chat Rooms")
    event = controller.atak_plugin(chat, "0badf00d", "all", mc.PortNum.ATAK_PLUGIN)
    remarks = event.find("detail/remarks")
    assert remarks.text == "hello"
    assert remarks.get("to") == "All Chat Rooms"
    assert event.find("detail/__chat").get("senderCallsign") == "BRAVO"


# --- no echo back onto the mesh ---------------------------------------------------------------


def test_mesh_carried_devices_are_not_sent_back_to_the_mesh():
    assert cot_parser._came_from_mesh(types.SimpleNamespace(platform="Meshtastic", connection_transport=None))
    assert cot_parser._came_from_mesh(types.SimpleNamespace(platform="ATAK-CIV", connection_transport="mesh"))
    assert not cot_parser._came_from_mesh(types.SimpleNamespace(platform="ATAK-CIV", connection_transport="tls"))


def _geochat_sent(chatroom, chat_id, text, dest_callsign=None, config=None):
    parser = cot_parser.CoTController.__new__(cot_parser.CoTController)
    parser.context = types.SimpleNamespace(app=types.SimpleNamespace(config=config or {}))
    sent = []
    parser.publish_to_meshtastic = sent.append
    parser.get_protobuf = lambda data, **kwargs: (data, kwargs)
    sender = types.SimpleNamespace(
        callsign="ALPHA", team=None, team_role=None, meshtastic_id=None, platform="ATAK-CIV", connection_transport="tls"
    )
    parser.db = mock.Mock()
    parser.db.session.execute.return_value.scalar_one_or_none.return_value = sender

    from bs4 import BeautifulSoup

    dest = '<dest callsign="{}"/>'.format(dest_callsign) if dest_callsign else ""
    xml = (
        '<event uid="GeoChat.ANDROID-phone.x.1" type="b-t-f"><detail>'
        '<__chat chatroom="{}" id="{}"><chatgrp uid0="ANDROID-phone" id="{}"/></__chat>{}'
        "</detail></event>"
    ).format(chatroom, chat_id, chat_id, dest)
    event = BeautifulSoup(xml, "xml").find("event")
    chat = event.find("__chat")
    parser._publish_geochat(event, chat, chat.find("chatgrp"), text)
    return sent


def _tak(data):
    packet = atak_pb2.TAKPacket()
    packet.ParseFromString(data.payload)
    return packet


def _chunked_tak(sent):
    """The TAKPacket carried by Raven chunk frames (portnum 256), reassembled."""
    from raven import mesh_chunks

    frames = [mesh_chunks.parse(data.payload) for data, _ in sent if data.portnum == mc.PortNum.PRIVATE_APP]
    assert frames and {f["total"] for f in frames} == {len(frames)}
    packet = atak_pb2.TAKPacket()
    packet.ParseFromString(b"".join(f["data"] for f in sorted(frames, key=lambda f: f["seq"])))
    return packet


def test_downlinked_room_chat_goes_as_uncompressed_raven_chunks():
    """Radios hand a portnum 72 packet to the phone still compressed; chunks pass untouched."""
    sent = _geochat_sent("Cyan", "Cyan", "on my way")
    assert [data.portnum for data, _ in sent] == [mc.PortNum.PRIVATE_APP]
    packet = _chunked_tak(sent)
    assert not packet.is_compressed
    assert (packet.contact.callsign, packet.contact.device_callsign) == (b"ALPHA", b"ANDROID-phone")
    assert (packet.chat.to, packet.chat.message) == (b"Cyan", b"on my way")


def test_classic_compressed_atak_packet_is_optional():
    sent = _geochat_sent("Cyan", "Cyan", "on my way", config={"RAVEN_MESHTASTIC_SEND_ATAK_PORT": True})
    assert [data.portnum for data, _ in sent] == [mc.PortNum.ATAK_PLUGIN, mc.PortNum.PRIVATE_APP]
    packet = _tak(sent[0][0])
    assert packet.is_compressed
    assert unishox2.decompress(packet.contact.callsign, 64) == "ALPHA"
    assert unishox2.decompress(packet.chat.message, 64) == "on my way"


def test_all_chat_goes_as_tak_chat_and_as_named_text():
    sent = _geochat_sent("All Chat Rooms", "All Chat Rooms", "hello all")
    assert _chunked_tak(sent).contact.callsign == b"ALPHA"
    (text,) = [data for data, _ in sent if data.portnum == mc.PortNum.TEXT_MESSAGE_APP]
    assert text.payload == b"ALPHA: hello all"


def test_long_tak_chat_goes_as_several_raven_chunks():
    import random as _r

    rng = _r.Random(7)
    text = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789 .,") for _ in range(400))
    sent = _geochat_sent("Cyan", "Cyan", text)
    assert len(sent) >= 2
    assert _chunked_tak(sent).chat.message == text.encode()


def test_direct_message_to_an_atak_phone_is_never_broadcast_as_text():
    sent = _geochat_sent("BRAVO", "ANDROID-bravo", "just you", dest_callsign="BRAVO")
    assert [data.portnum for data, _ in sent] == [mc.PortNum.PRIVATE_APP]
    assert _chunked_tak(sent).chat.to == b"ANDROID-bravo"


def test_chat_from_a_mesh_carried_phone_is_not_echoed():
    parser = cot_parser.CoTController.__new__(cot_parser.CoTController)
    parser.publish_to_meshtastic = mock.Mock()
    parser.db = mock.Mock()
    parser.db.session.execute.return_value.scalar_one_or_none.return_value = types.SimpleNamespace(
        platform="ATAK-CIV", connection_transport="mesh"
    )
    from bs4 import BeautifulSoup

    event = BeautifulSoup(
        '<event><detail><__chat chatroom="Cyan" id="Cyan"><chatgrp uid0="ANDROID-phone"/></__chat></detail></event>',
        "xml",
    ).find("event")
    chat = event.find("__chat")
    parser._publish_geochat(event, chat, chat.find("chatgrp"), "hi")
    parser.publish_to_meshtastic.assert_not_called()


def test_on_mesh_needs_the_mesh_and_a_recent_hearing():
    import datetime

    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    assert EUD(uid="a", connection_transport="mesh", mesh_rx_at=now).on_mesh() is True
    assert EUD(uid="b", connection_transport="mesh", mesh_rx_at=now - datetime.timedelta(minutes=20)).on_mesh() is False
    assert EUD(uid="c", connection_transport="tls", mesh_rx_at=now).on_mesh() is False
    assert EUD(uid="d", connection_transport="mesh", mesh_rx_at=now, federated_from="peer").on_mesh() is False
    assert EUD(uid="e", connection_transport="mesh").on_mesh() is False


def test_eud_json_says_on_mesh(app):
    _phone(app, last_status="Disconnected", connection_transport="tls")
    _controller(app).note_phone_on_mesh("ANDROID-phone", "0badf00d")
    with app.app_context():
        eud = db.session.execute(db.select(EUD).where(EUD.uid == "ANDROID-phone")).scalar_one()
        assert eud.to_json(include_data_packages=False)["on_mesh"] is True


def _chat_from_bravo(controller, to):
    contact = atak_pb2.TAKPacket(is_compressed=True)
    contact.contact.callsign = _compressed("BRAVO")
    contact.contact.device_callsign = _compressed("ANDROID-bravo")
    controller.atak_plugin(contact, "0badf00d", "all", mc.PortNum.ATAK_PLUGIN)
    chat = atak_pb2.TAKPacket(is_compressed=True)
    chat.contact.CopyFrom(contact.contact)
    chat.chat.message = _compressed("just you")
    chat.chat.to = _compressed(to)
    return chat


def test_mesh_direct_message_goes_to_the_recipient_only(app):
    _phone(app, last_status="Connected", connection_transport="tls")  # ANDROID-phone, callsign ALPHA
    controller = _controller(app)
    controller.insert_or_update_eud = mock.Mock()
    controller._publish = mock.Mock()
    chat = _chat_from_bravo(controller, "ANDROID-phone")

    event = controller.atak_plugin(chat, "0badf00d", "all", mc.PortNum.ATAK_PLUGIN)
    detail_chat = event.find("detail/__chat")
    assert (detail_chat.get("chatroom"), detail_chat.get("id")) == ("ALPHA", "ANDROID-phone")
    assert event.find("detail/__chat/chatgrp").get("uid1") == "ANDROID-phone"

    controller._convert_and_publish(chat, "0badf00d", "all", mc.PortNum.ATAK_PLUGIN)
    targets = [(c.args[0], c.args[1]) for c in controller._publish.call_args_list]
    assert ("dms", "ANDROID-phone") in targets
    assert not any(exchange == "groups" for exchange, _ in targets)


def test_mesh_chat_to_a_room_goes_to_the_group(app):
    controller = _controller(app)
    controller.insert_or_update_eud = mock.Mock()
    controller._publish = mock.Mock()
    chat = _chat_from_bravo(controller, "All Chat Rooms")
    controller._convert_and_publish(chat, "0badf00d", "all", mc.PortNum.ATAK_PLUGIN)
    targets = [(c.args[0], c.args[1]) for c in controller._publish.call_args_list]
    assert ("groups", "{}.OUT".format(app.config.get("RAVEN_MESHTASTIC_GROUP"))) in targets
    assert not any(exchange == "dms" for exchange, _ in targets)


def test_connected_phone_without_a_recorded_transport_stays_direct(app):
    """TAK Server mode feed rows and phones not reconnected since the upgrade have no transport."""
    _phone(app, last_status="Connected", connection_transport=None)
    _controller(app).note_phone_on_mesh("ANDROID-phone", "0badf00d")
    eud = _row(app)
    assert eud.connection_transport is None and eud.relayed_by is None


def test_mesh_hearing_never_marks_queued_offline_chat_delivered(app):
    """offline_chat stamps rows older than last_rx_at delivered; a mesh PLI must not move it."""
    import datetime

    before = datetime.datetime(2026, 12, 1, 0, 0, 0)
    _phone(app, last_status="Disconnected", connection_transport="tls", last_rx_at=before)
    _controller(app).note_phone_on_mesh("ANDROID-phone", "0badf00d")
    assert _row(app).last_rx_at == before


def test_mesh_columns_migration_follows_the_network_page_one():
    import importlib.util
    import os

    import raven

    path = os.path.join(os.path.dirname(raven.__file__), "migrations", "versions", "b4d2e8f1a6c3_eud_mesh_columns.py")
    spec = importlib.util.spec_from_file_location("mesh_columns_migration", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.down_revision == "e7c1a9d35b42"
    assert [name for name, _ in module._COLUMNS] == ["mesh_rx_at", "mesh_radio_id"]


def test_team_and_role_names_are_atak_spelling():
    assert mc._team_name(atak_pb2.Team.Value("Dark_Blue")) == "Dark Blue"
    assert mc._team_name(atak_pb2.Team.Value("Cyan")) == "Cyan"
    assert mc._role_name(atak_pb2.MemberRole.Value("TeamMember")) == "Team Member"
    assert mc._role_name(atak_pb2.MemberRole.Value("ForwardObserver")) == "Forward Observer"
    assert mc._role_name(atak_pb2.MemberRole.Value("RTO")) == "RTO"
    # and back the way the CoT parser sends them
    group = cot_parser._tak_group("Dark Blue", "Forward Observer")
    assert (mc._team_name(group.team), mc._role_name(group.role)) == ("Dark Blue", "Forward Observer")


def _user_in_group(app, name, direction="IN"):
    from raven.models.Group import Group
    from raven.models.GroupUser import GroupUser
    from raven.models.user import User

    with app.app_context():
        user = User(username="mesh-" + name, email=name + "@example.com", password="x", active=True)
        user.fs_uniquifier = "mesh-" + name
        group = Group()
        group.name = name
        group.type = "SYSTEM"
        group.bitpos = 7
        db.session.add_all([user, group])
        db.session.commit()
        db.session.add(GroupUser(user_id=user.id, group_id=group.id, direction=direction, enabled=True))
        db.session.commit()
        return user.id


def _pli_from_phone(controller):
    pli = atak_pb2.TAKPacket(is_compressed=True)
    pli.contact.callsign = _compressed("ALPHA")
    pli.contact.device_callsign = _compressed("ANDROID-phone")
    pli.pli.latitude_i = -272529620
    pli.pli.longitude_i = 1530165140
    controller._publish = mock.Mock()
    controller._convert_and_publish(pli, "0badf00d", "all", mc.PortNum.ATAK_PLUGIN)
    return [(c.args[0], c.args[1]) for c in controller._publish.call_args_list]


def test_enrolled_phone_on_the_mesh_reaches_its_own_groups(app):
    """Over LTE a phone's position goes to its account's groups; heard through its radio it
    has to go there too, not only to Meshtastic group members."""
    user_id = _user_in_group(app, "Cyan")
    _phone(app, last_status="Disconnected", connection_transport="tls", user_id=user_id)
    targets = _pli_from_phone(_controller(app))
    assert ("groups", "Cyan.OUT") in targets
    assert ("groups", "{}.OUT".format(app.config.get("RAVEN_MESHTASTIC_GROUP"))) in targets


def test_enrolled_phone_without_groups_goes_to_anon(app):
    user_id = _user_in_group(app, "Readers", direction="OUT")  # can read, not send
    _phone(app, last_status="Disconnected", connection_transport="tls", user_id=user_id)
    targets = _pli_from_phone(_controller(app))
    assert ("groups", "__ANON__.OUT") in targets
    assert ("groups", "Readers.OUT") not in targets


def test_unknown_mesh_device_stays_in_the_meshtastic_group(app):
    controller = _controller(app)
    controller.insert_or_update_eud = mock.Mock()
    targets = _pli_from_phone(controller)
    assert [t for t in targets if t[0] == "groups"] == [
        ("groups", "{}.OUT".format(app.config.get("RAVEN_MESHTASTIC_GROUP")))
    ]


def test_phone_heard_over_the_mesh_gets_a_server_ping_now_and_then(app):
    _phone(app, last_status="Disconnected", connection_transport="tls")
    controller = _controller(app)
    controller.current_channel = "TAK"
    controller._send_receipt = mock.Mock()
    controller.note_phone_on_mesh("ANDROID-phone", "0badf00d")
    controller.note_phone_on_mesh("ANDROID-phone", "0badf00d")
    controller._send_receipt.assert_called_once_with(0x0BADF00D, 0, (), "TAK")


def test_server_packets_carry_hop_start_for_firmware_2_8(app):
    from meshtastic.protobuf import mqtt_pb2

    """2.8 firmware drops downlinked packets whose hop_start is missing ("pre-hop drop")."""
    controller = _controller(app)
    sent = []
    controller._publish = lambda exchange, key, body, ttl=True: sent.append(body)
    with mock.patch.object(mc.MeshtasticController, "_config", new_callable=mock.PropertyMock) as config:
        config.return_value = {"RAVEN_MESHTASTIC_DOWNLINK_CHANNELS": {"TAK": {}}, "RAVEN_MESHTASTIC_TOPIC": "raven"}
        controller._server_node = lambda: 0x3D5CB0DB
        controller._send_receipt(0x9C8DF872, 0, (), "TAK")
    envelope = mqtt_pb2.ServiceEnvelope()
    envelope.ParseFromString(sent[0])
    assert envelope.packet.hop_start == envelope.packet.hop_limit == 3


# --- an LTE user's PLI onto the mesh -------------------------------------------------------


class _Clock:
    def __init__(self):
        self.later = []

    def call_later(self, delay, callback):
        self.later.append((delay, callback))


def _pli_parser(eud, points, config=None):
    """A CoTController stand-in whose DB returns `eud` and the points by pk; records what it sends."""
    parser = cot_parser.CoTController.__new__(cot_parser.CoTController)
    parser.context = mock.MagicMock()
    parser.context.app.config = config or {}
    parser.logger = mock.Mock()
    parser._pli_sent_at = {}
    parser._pli_pending = {}
    parser.rabbit_connection = _Clock()
    parser.db = mock.Mock()
    parser.db.session.execute.return_value.scalar_one_or_none.return_value = eud
    parser.db.session.get.side_effect = lambda model, pk: points.get(pk)
    sent = []
    parser.publish_to_meshtastic = sent.append
    parser.get_protobuf = lambda data, **kwargs: (data, kwargs)
    return parser, sent


def _lte_eud():
    return types.SimpleNamespace(
        uid="BRAVO-uid", callsign="BRAVO", team=None, team_role=None, meshtastic_id=None,
        platform="WinTAK-CIV", connection_transport="tls", last_meshtastic_publish=None,
    )


def _point(pk, lat, lon=153.0):
    import datetime

    return types.SimpleNamespace(
        id=pk, latitude=lat, longitude=lon, hae=10.0, course=None, speed=None, battery=None,
        timestamp=datetime.datetime(2026, 12, 21, 8, 0, 0),
    )


def _event(uid, cot_type):
    from bs4 import BeautifulSoup

    xml = '<event uid="{}" type="{}"><point lat="1" lon="1" hae="0" ce="0" le="0"/></event>'.format(uid, cot_type)
    return BeautifulSoup(xml, "xml").find("event")


def _positions(sent):
    return [data for data, _ in sent if data.portnum == mc.PortNum.POSITION_APP]


def test_a_marker_from_an_lte_user_never_moves_the_user_on_the_mesh():
    eud = _lte_eud()
    parser, sent = _pli_parser(eud, {1: _point(1, -27.0)})
    parser._publish_position(_event("marker-uid-1", "a-h-G"), "BRAVO-uid", 1)
    parser._publish_position(_event("GeoChat.BRAVO-uid.All Chat Rooms.x", "b-t-f"), "BRAVO-uid", 1)
    assert sent == []
    assert eud.last_meshtastic_publish is None


def test_own_pli_goes_out_and_a_move_after_the_gap_goes_out_at_once():
    import datetime

    eud = _lte_eud()
    points = {1: _point(1, -27.0), 2: _point(2, -27.001)}  # about 110 m apart
    parser, sent = _pli_parser(eud, points)
    parser._publish_position(_event("BRAVO-uid", "a-f-G-U-C"), "BRAVO-uid", 1)
    assert len(_positions(sent)) == 1
    eud.last_meshtastic_publish -= datetime.timedelta(seconds=11)
    parser._publish_position(_event("BRAVO-uid", "a-f-G-U-C"), "BRAVO-uid", 2)
    assert len(_positions(sent)) == 2


def test_standing_still_waits_for_the_interval():
    eud = _lte_eud()
    points = {1: _point(1, -27.0), 2: _point(2, -27.00001)}  # about 1 m
    parser, sent = _pli_parser(eud, points)
    parser._publish_position(_event("BRAVO-uid", "a-f-G-U-C"), "BRAVO-uid", 1)
    parser._publish_position(_event("BRAVO-uid", "a-f-G-U-C"), "BRAVO-uid", 2)
    assert len(_positions(sent)) == 1
    assert parser.rabbit_connection.later == []


def test_a_move_inside_the_gap_is_held_and_sent_with_the_newest_point():
    import datetime

    eud = _lte_eud()
    points = {1: _point(1, -27.0), 2: _point(2, -27.001), 3: _point(3, -27.002)}
    parser, sent = _pli_parser(eud, points)
    parser._publish_position(_event("BRAVO-uid", "a-f-G-U-C"), "BRAVO-uid", 1)
    parser._publish_position(_event("BRAVO-uid", "a-f-G-U-C"), "BRAVO-uid", 2)
    parser._publish_position(_event("BRAVO-uid", "a-f-G-U-C"), "BRAVO-uid", 3)
    assert len(_positions(sent)) == 1
    assert len(parser.rabbit_connection.later) == 1  # one timer, carrying the newest point
    delay, flush = parser.rabbit_connection.later[0]
    assert 0 < delay <= 10
    eud.last_meshtastic_publish -= datetime.timedelta(seconds=10)
    flush()
    positions = _positions(sent)
    assert len(positions) == 2
    from meshtastic.protobuf import mesh_pb2

    last = mesh_pb2.Position()
    last.ParseFromString(positions[-1].payload)
    assert last.latitude_i == int(-27.002 / 1e-7)


def test_mesh_carried_user_is_not_echoed_back():
    eud = _lte_eud()
    eud.connection_transport = radio_link.TRANSPORT_MESH
    parser, sent = _pli_parser(eud, {1: _point(1, -27.0)})
    parser._publish_position(_event("BRAVO-uid", "a-f-G-U-C"), "BRAVO-uid", 1)
    assert sent == []


# --- map items between LTE users and the mesh ------------------------------------------------


def _marker_xml(uid="marker-1", cot_type="a-h-G", lat="-27.1", extra="", marti=""):
    return (
        '<event version="2.0" uid="{}" type="{}" how="h-g-i-g-o" time="2026-12-21T08:00:00Z" '
        'start="2026-12-21T08:00:00Z" stale="2026-12-22T08:00:00Z">'
        '<point lat="{}" lon="153.0" hae="0" ce="9999999" le="9999999"/>'
        '<detail><contact callsign="H.1"/>{}{}<__serverdestination destinations="1.2.3.4:4242:tcp:BRAVO"/>'
        "</detail></event>"
    ).format(uid, cot_type, lat, extra, "<marti>{}</marti>".format(marti) if marti else "")


def _marker_parser(sender=None, dest_rows=(), config=None):
    """A CoTController stand-in for _share_with_mesh: the sender EUD (an LTE WinTAK user by
    default), the EUDs a <marti><dest> lookup finds, and what it sends."""
    parser, sent = _pli_parser(sender or _lte_eud(), {}, config=config)
    parser.db.session.execute.return_value.scalars.return_value.all.return_value = list(dest_rows)
    return parser, sent


def _share(parser, xml, uid="BRAVO-uid", **body):
    from bs4 import BeautifulSoup

    body = dict(body, uid=uid, cot=xml)
    parser._share_with_mesh(body, BeautifulSoup(xml, "xml").find("event"), uid, False)


def _shared_event(sent):
    """The CoT a Raven-chunked map item carries, inflated as the Raven Mesh plugin does."""
    import zlib

    packet = _chunked_tak(sent)
    assert packet.WhichOneof("payload_variant") == "detail"
    inflater = zlib.decompressobj()
    text = inflater.decompress(packet.detail, 16384)
    assert inflater.eof and not inflater.unconsumed_tail
    return packet, text.decode("utf-8")


def test_a_marker_goes_to_the_mesh_as_deflated_cot_in_raven_chunks():
    parser, sent = _marker_parser()
    _share(parser, _marker_xml())
    assert {data.portnum for data, _ in sent} == {mc.PortNum.PRIVATE_APP}
    assert all(kwargs["to_id"] == cot_parser.BROADCAST_NUM for _, kwargs in sent)
    packet, xml = _shared_event(sent)
    assert not packet.is_compressed
    assert (packet.contact.callsign, packet.contact.device_callsign) == (b"BRAVO", b"BRAVO-uid")
    assert xml.startswith("<event") and xml.endswith("</event>")
    assert 'uid="marker-1"' in xml and 'type="a-h-G"' in xml and 'lat="-27.1"' in xml
    assert "__serverdestination" not in xml and "marti" not in xml


def test_a_marker_never_goes_on_port_72_even_with_the_classic_packet_on():
    parser, sent = _marker_parser(config={"RAVEN_MESHTASTIC_SEND_ATAK_PORT": True})
    _share(parser, _marker_xml())
    assert sent and {data.portnum for data, _ in sent} == {mc.PortNum.PRIVATE_APP}


def test_sharing_markers_can_be_switched_off():
    parser, sent = _marker_parser(config={"RAVEN_MESHTASTIC_SHARE_MARKERS": False})
    _share(parser, _marker_xml())
    assert sent == []


def test_own_pli_chat_and_never_shared_types_are_not_map_items():
    parser, sent = _marker_parser()
    _share(parser, _marker_xml(uid="BRAVO-uid", cot_type="a-f-G-U-C"))
    _share(parser, _marker_xml(uid="GeoChat.BRAVO-uid.All Chat Rooms.1", cot_type="b-t-f"))
    for cot_type in ("t-x-c-t", "t-x-takp-v", "b-f-t-r", "b-i-v", "t-x-m-c", "b-m-p-s-p-loc"):
        _share(parser, _marker_xml(uid="item-" + cot_type, cot_type=cot_type))
    _share(parser, _marker_xml(uid="relay-1", extra='<takv platform="ATAK-CIV"/>'))
    _share(parser, _marker_xml(uid="feed-1", cot_type="b-m-p-s-m", extra='<__video url="rtsp://x"/>'))
    assert sent == []


def test_shapes_routes_and_alerts_are_map_items():
    for cot_type in ("u-d-f", "u-rb-a", "b-m-r", "b-r-f-h-c", "b-a-o-tbl", "b-m-p-s-m", "a-u-G"):
        assert cot_parser._mesh_shareable_type(cot_type, "item", "BRAVO-uid"), cot_type
    assert not cot_parser._mesh_shareable_type("a-f-G-U-C", "BRAVO-uid", "BRAVO-uid")


def test_a_mesh_carried_or_federated_or_mesh_injected_item_is_not_echoed():
    eud = _lte_eud()
    eud.connection_transport = radio_link.TRANSPORT_MESH
    parser, sent = _marker_parser(sender=eud)
    _share(parser, _marker_xml())
    assert sent == []

    parser, sent = _marker_parser()
    _share(parser, _marker_xml(), from_mesh=True)
    from bs4 import BeautifulSoup

    xml = _marker_xml()
    parser._share_with_mesh({"uid": "BRAVO-uid", "cot": xml}, BeautifulSoup(xml, "xml").find("event"), "BRAVO-uid", True)
    _share(parser, _marker_xml(), uid=None)
    assert sent == []


def test_the_same_item_resent_on_every_route_goes_out_once():
    parser, sent = _marker_parser()
    _share(parser, _marker_xml())
    first = len(sent)
    _share(parser, _marker_xml())
    _share(parser, _marker_xml(extra='<_flow-tags_ TAK-Server-x="2026-12-21T08:00:01Z"/>'))
    assert len(sent) == first
    _share(parser, _marker_xml(lat="-27.2"))  # moved: news
    assert len(sent) == 2 * first
    with mock.patch.object(cot_parser.time, "monotonic", return_value=cot_parser.time.monotonic() + 61):
        _share(parser, _marker_xml(lat="-27.2"))
    assert len(sent) == 3 * first


def test_an_oversize_item_is_not_sent():
    import random as _r

    rng = _r.Random(3)
    noise = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(5000))
    parser, sent = _marker_parser()
    _share(parser, _marker_xml(extra="<remarks>{}</remarks>".format(noise)))
    assert sent == []
    parser.logger.info.assert_called()


def test_an_item_addressed_only_to_lte_users_stays_off_the_mesh():
    lte = types.SimpleNamespace(platform="ATAK-CIV", connection_transport="tls")
    parser, sent = _marker_parser(dest_rows=[lte])
    _share(parser, _marker_xml(marti='<dest callsign="BRAVO"/><dest uid="ANDROID-c"/>'))
    assert sent == []

    on_mesh = types.SimpleNamespace(platform="ATAK-CIV", connection_transport=radio_link.TRANSPORT_MESH)
    parser, sent = _marker_parser(dest_rows=[on_mesh])
    _share(parser, _marker_xml(marti='<dest callsign="ALPHA"/>'))
    assert "marti" not in _shared_event(sent)[1]


def test_a_delete_follows_only_items_this_server_shared():
    delete = (
        '<event version="2.0" uid="del-{0}" type="t-x-d-d" how="h-g-i-g-o" time="2026-12-21T08:00:00Z" '
        'start="2026-12-21T08:00:00Z" stale="2026-12-21T08:00:20Z"><point lat="0" lon="0" hae="0" ce="0" le="0"/>'
        '<detail><link uid="{0}" relation="none" type="none"/><__forcedelete/></detail></event>'
    )
    parser, sent = _marker_parser()
    _share(parser, delete.format("never-shared"))
    _share(parser, delete.format("BRAVO-uid"))  # a disconnect: links the sender itself
    assert sent == []
    _share(parser, _marker_xml())
    sent.clear()
    _share(parser, delete.format("marker-1"))
    from bs4 import BeautifulSoup

    shared = BeautifulSoup(_shared_event(sent)[1], "xml").find("event")
    assert shared["type"] == "t-x-d-d" and shared.find("link")["uid"] == "marker-1"


def _detail_packet(xml_bytes, deflate=True):
    import zlib

    packet = atak_pb2.TAKPacket(is_compressed=False)
    packet.contact.callsign = b"ALPHA"
    packet.contact.device_callsign = b"ANDROID-phone"
    packet.detail = zlib.compress(xml_bytes) if deflate else xml_bytes
    return packet


def _uplinked(controller, packet):
    controller._publish = mock.Mock()
    controller._convert_and_publish(packet, "0badf00d", "all", mc.PortNum.ATAK_PLUGIN)
    return [(c.args[0], c.args[1], c.args[2]) for c in controller._publish.call_args_list]


def test_a_map_item_from_a_mesh_phone_becomes_published_cot(app):
    import json

    _phone(app, last_status="Disconnected", connection_transport="tls")
    xml = _marker_xml(uid="mesh-marker", marti='<dest callsign="BRAVO"/>').encode()
    published = _uplinked(_controller(app), _detail_packet(xml))
    groups = [body for exchange, _, body in published if exchange == "groups"]
    assert groups and any(exchange == "firehose" for exchange, _, _ in published)
    body = json.loads(groups[0])
    assert body["uid"] == "ANDROID-phone" and body["from_mesh"] is True
    assert 'uid="mesh-marker"' in body["cot"] and 'type="a-h-G"' in body["cot"]
    assert "marti" not in body["cot"] and "__serverdestination" not in body["cot"]
    assert _row(app).connection_transport == radio_link.TRANSPORT_MESH


def test_a_map_item_arriving_as_chunks_is_published(app):
    from raven import mesh_chunks

    _phone(app, last_status="Disconnected", connection_transport="tls")
    controller = _controller(app)
    controller.chunks = mesh_chunks.Reassembler()
    controller._send_receipt = mock.Mock()
    controller._publish = mock.Mock()
    payload = _detail_packet(_marker_xml(uid="chunked-marker").encode()).SerializeToString()
    packet = types.SimpleNamespace(**{"from": 0x0BADF00D})
    for frame in mesh_chunks.data_frames(77, payload):
        controller._handle_chunk(packet, frame, "0badf00d", "all", "TAK")
    bodies = [c.args[2] for c in controller._publish.call_args_list if c.args[0] == "groups"]
    assert bodies and "chunked-marker" in bodies[0]


def test_zip_bombs_and_bad_items_from_the_mesh_are_dropped(app):
    import zlib

    bomb = zlib.compress(b"<event>" + b" " * 2_000_000 + b"</event>", 9)
    assert len(bomb) <= mc.MESH_DETAIL_MAX
    assert mc._inflate_detail(bomb) is None
    assert mc._inflate_detail(b"x" * (mc.MESH_DETAIL_MAX + 1)) is None
    assert mc._inflate_detail(zlib.compress(b"<event/>")[:-3]) is None  # truncated
    assert mc._inflate_detail(b"not zlib") is None

    for xml in (
        '<!DOCTYPE e [<!ENTITY a "aaaa">]><event uid="x" type="a-h-G"><point lat="1" lon="1"/></event>',
        '<event uid="x" type="a-h-G"></event>',  # no point
        '<event type="a-h-G"><point lat="1" lon="1"/></event>',  # no uid
        '<event uid="x" type="a-h-G"><point lat="nan" lon="1"/></event>',
        '<detail><event uid="x" type="a-h-G"><point lat="1" lon="1"/></event></detail>',
        "not xml at all",
    ):
        assert mc._detail_event(xml) is None, xml

    controller = _controller(app)
    controller.insert_or_update_eud = mock.Mock()
    published = _uplinked(controller, _detail_packet(bomb, deflate=False))
    assert published == []
