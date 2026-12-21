"""Raven Mesh chunk frames (raven/mesh_chunks.py) and the controller putting them back together."""

from unittest import mock

import pytest

from raven import mesh_chunks as mc_chunks
from raven.controllers import meshtastic_controller as mc
from raven.proto import atak_pb2
from meshtastic.protobuf import mesh_pb2, mqtt_pb2


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_golden_frames():
    assert mc_chunks.data_frames(0x01020304, b"abc") == [b"RM\x01\x01\x01\x02\x03\x04\x00\x01abc"]
    assert mc_chunks.receipt(0x01020304) == b"RM\x01\x02\x01\x02\x03\x04\x00\x00"
    assert mc_chunks.receipt(0xA0B0C0D0, [3, 1, 3]) == b"RM\x01\x02\xa0\xb0\xc0\xd0\x01\x02\x01\x03"


def test_frames_fit_a_meshtastic_packet_and_parse_back():
    content = bytes(range(256)) * 3
    frames = mc_chunks.data_frames(7, content)
    assert len(frames) == 4 and all(len(f) <= mc_chunks.MAX_PAYLOAD for f in frames)
    parsed = [mc_chunks.parse(f) for f in frames]
    assert [p["seq"] for p in parsed] == [0, 1, 2, 3] and {p["total"] for p in parsed} == {4}
    assert b"".join(p["data"] for p in parsed) == content
    receipt = mc_chunks.parse(mc_chunks.receipt(7, [2]))
    assert (receipt["type"], receipt["status"], receipt["missing"]) == (mc_chunks.TYPE_RECEIPT, 1, [2])


@pytest.mark.parametrize(
    "payload",
    [b"", b"hello world", b"XX\x01\x01\x00\x00\x00\x01\x00\x01", b"RM\x02\x01\x00\x00\x00\x01\x00\x01",
     b"RM\x01\x01\x00\x00\x00\x01\x02\x02", b"RM\x01\x01\x00\x00\x00\x01\x00\x00", b"RM\x01\x09\x00\x00\x00\x01\x00\x00",
     b"RM\x01\x02\x00\x00\x00\x01\x01\x03\x01"],
)
def test_foreign_or_broken_payloads_are_refused(payload):
    with pytest.raises(mc_chunks.FrameError):
        mc_chunks.parse(payload)


def test_out_of_order_duplicates_and_redelivery():
    clock = Clock()
    assembler = mc_chunks.Reassembler(clock)
    frames = [mc_chunks.parse(f) for f in mc_chunks.data_frames(9, b"x" * 500)]
    assert assembler.add(1, frames[2]) is None
    assert assembler.add(1, frames[2]) is None  # a resent piece
    assert assembler.add(1, frames[0]) is None
    content, first = assembler.add(1, frames[1])
    assert first and content == b"x" * 500
    assert assembler.add(1, frames[1]) == (b"", False)  # late duplicate: receipt again, no redelivery
    # the same msg_id from another radio is another message
    assert assembler.add(2, frames[0]) is None


def test_stalled_set_asks_once_for_missing_pieces_then_is_dropped():
    clock = Clock()
    assembler = mc_chunks.Reassembler(clock)
    frames = [mc_chunks.parse(f) for f in mc_chunks.data_frames(5, b"y" * 700)]
    assembler.add(3, frames[0], "Ops")
    assembler.add(3, frames[2], "Ops")
    assert assembler.stalled() == []
    clock.now += mc_chunks.MISSING_AFTER_S
    assert assembler.stalled() == [(3, 5, [1, 3], "Ops")]
    assert assembler.stalled() == []
    clock.now += mc_chunks.DROP_S + 1
    assembler.stalled()
    assert assembler.sets == {}


def test_too_long_a_message_is_refused():
    with pytest.raises(mc_chunks.FrameError):
        mc_chunks.data_frames(1, b"z" * (mc_chunks.MAX_CHUNK * mc_chunks.MAX_CHUNKS + 1))


# --- in the controller ------------------------------------------------------------------------


def _controller(app):
    controller = mc.MeshtasticController.__new__(mc.MeshtasticController)
    controller.context = app.app_context()
    controller.logger = mock.Mock()
    controller.chunks = mc_chunks.Reassembler(Clock())
    controller._convert_and_publish = mock.Mock()
    controller._publish = mock.Mock()
    return controller


def _long_chat():
    packet = atak_pb2.TAKPacket(is_compressed=False)
    packet.contact.callsign = b"ALPHA"
    packet.contact.device_callsign = b"ANDROID-alpha"
    packet.chat.message = ("Contact at grid 1234 5678, three vehicles moving north. " * 8).encode()
    packet.chat.to = b"All Chat Rooms"
    return packet


def _mesh_packet(sender, payload):
    packet = mesh_pb2.MeshPacket()
    setattr(packet, "from", sender)
    packet.to = 0xFFFFFFFF
    packet.decoded.portnum = mc.PortNum.PRIVATE_APP
    packet.decoded.payload = payload
    return packet


def test_complete_set_is_handled_like_an_atak_packet_and_receipted(app):
    app.config["RAVEN_MESHTASTIC_DOWNLINK_CHANNELS"] = {"Ops": "AQ=="}
    controller = _controller(app)
    chat = _long_chat()
    frames = mc_chunks.data_frames(0xBEEF, chat.SerializeToString())
    assert len(frames) > 1
    for frame in reversed(frames):
        controller._handle_chunk(_mesh_packet(0x0BADF00D, frame), frame, "0badf00d", "all", "Ops")

    (call,) = controller._convert_and_publish.call_args_list
    handled, from_id, to_id, portnum = call.args
    assert handled == chat and portnum == mc.PortNum.ATAK_PLUGIN and from_id == "0badf00d"

    (published,) = controller._publish.call_args_list
    exchange, routing_key, body = published.args
    assert (exchange, routing_key) == ("amq.topic", "{}.2.e.Ops.outgoing".format(app.config["RAVEN_MESHTASTIC_TOPIC"]))
    envelope = mqtt_pb2.ServiceEnvelope()
    envelope.ParseFromString(body)
    assert envelope.packet.to == 0x0BADF00D and envelope.channel_id == "Ops"
    assert envelope.packet.decoded.portnum == mc.PortNum.PRIVATE_APP
    receipt = mc_chunks.parse(envelope.packet.decoded.payload)
    assert (receipt["msg_id"], receipt["status"]) == (0xBEEF, mc_chunks.STATUS_COMPLETE)
    assert getattr(envelope.packet, "from") == controller._server_node()


def test_resent_piece_of_a_delivered_message_only_repeats_the_receipt(app):
    app.config["RAVEN_MESHTASTIC_DOWNLINK_CHANNELS"] = {"Ops": "AQ=="}
    controller = _controller(app)
    frames = mc_chunks.data_frames(1, _long_chat().SerializeToString())
    for frame in frames + frames[-1:]:
        controller._handle_chunk(_mesh_packet(5, frame), frame, "00000005", "all", "Ops")
    assert controller._convert_and_publish.call_count == 1
    assert controller._publish.call_count == 2


def test_no_receipt_on_a_channel_without_downlink(app):
    app.config["RAVEN_MESHTASTIC_DOWNLINK_CHANNELS"] = {}
    controller = _controller(app)
    (frame,) = mc_chunks.data_frames(2, b"\x08\x00")
    controller._handle_chunk(_mesh_packet(5, frame), frame, "00000005", "all", "Ops")
    controller._publish.assert_not_called()


def test_other_private_app_traffic_and_receipts_are_ignored(app):
    controller = _controller(app)
    for payload in (b"someone else's app", mc_chunks.receipt(3)):
        controller._handle_chunk(_mesh_packet(5, payload), payload, "00000005", "all", "Ops")
    controller._convert_and_publish.assert_not_called()
    controller._publish.assert_not_called()


def test_stalled_set_gets_a_missing_receipt(app):
    app.config["RAVEN_MESHTASTIC_DOWNLINK_CHANNELS"] = {"Ops": "AQ=="}
    controller = _controller(app)
    frames = mc_chunks.data_frames(4, _long_chat().SerializeToString())
    controller._handle_chunk(_mesh_packet(5, frames[0]), frames[0], "00000005", "all", "Ops")
    controller.chunks.clock.now += mc_chunks.MISSING_AFTER_S
    other = mc_chunks.data_frames(99, b"\x08\x00")[0]
    controller._handle_chunk(_mesh_packet(6, other), other, "00000006", "all", "Ops")
    receipts = []
    for call in controller._publish.call_args_list:
        envelope = mqtt_pb2.ServiceEnvelope()
        envelope.ParseFromString(call.args[2])
        receipts.append((envelope.packet.to, mc_chunks.parse(envelope.packet.decoded.payload)))
    missing = [r for to, r in receipts if to == 5]
    assert missing and missing[0]["status"] == mc_chunks.STATUS_MISSING
    assert missing[0]["missing"] == list(range(1, len(frames)))
