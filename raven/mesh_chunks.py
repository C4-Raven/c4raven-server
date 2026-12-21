"""Raven Mesh chunk frames: a TAKPacket too big for one Meshtastic packet, sent in pieces.

The Raven Mesh ATAK plugin sends a chat that fits one packet as a plain TAKPacket on portnum
ATAK_PLUGIN (72). A longer one is serialized (is_compressed false, full text) and cut into DATA
frames on portnum PRIVATE_APP (256), each acknowledged hop by hop by the radios and resent by the
plugin up to the user's retry count. When the set is complete the server answers with a RECEIPT
to the sender's radio, or lists the pieces still missing, so the plugin resends only those.

Frame (Data.payload), integers big-endian:

    0-1  magic b"RM"     2  version 1     3  type
    DATA     4-7 msg_id   8 seq (0-based)   9 total (1..255)   10.. bytes of the TAKPacket
    RECEIPT  4-7 msg_id   8 status (0 complete, 1 missing)   9 n   10.. n missing seq numbers
"""

import struct
import time

MAGIC = b"RM"
VERSION = 1
TYPE_DATA = 1
TYPE_RECEIPT = 2
STATUS_COMPLETE = 0
STATUS_MISSING = 1
HEADER = 10
# Meshtastic's Data payload limit (DATA_PAYLOAD_LEN) and what is left for a chunk
MAX_PAYLOAD = 233
MAX_CHUNK = MAX_PAYLOAD - HEADER
MAX_CHUNKS = 255
# A set that stops growing for this long gets one "missing" receipt; after DROP_S it is dropped
MISSING_AFTER_S = 60
DROP_S = 600
# Sets tracked at once (per server), oldest dropped first: a radio can't flood memory
MAX_SETS = 500


class FrameError(ValueError):
    pass


def parse(payload: bytes) -> dict:
    """A frame as a dict: {"type", "msg_id", ...}. FrameError when it isn't one of ours."""
    payload = bytes(payload)
    if len(payload) < HEADER or payload[:2] != MAGIC or payload[2] != VERSION:
        raise FrameError("not a Raven Mesh frame")
    kind = payload[3]
    (msg_id,) = struct.unpack(">I", payload[4:8])
    if kind == TYPE_DATA:
        seq, total = payload[8], payload[9]
        if total == 0 or seq >= total:
            raise FrameError("bad chunk numbering {}/{}".format(seq, total))
        return {"type": kind, "msg_id": msg_id, "seq": seq, "total": total, "data": payload[HEADER:]}
    if kind == TYPE_RECEIPT:
        status, count = payload[8], payload[9]
        missing = list(payload[HEADER : HEADER + count])
        if len(missing) != count:
            raise FrameError("short receipt")
        return {"type": kind, "msg_id": msg_id, "status": status, "missing": missing}
    raise FrameError("unknown frame type {}".format(kind))


def data_frames(msg_id: int, content: bytes) -> list:
    """content cut into DATA frames (what the plugin sends; used by tests and any server sender)."""
    pieces = [content[i : i + MAX_CHUNK] for i in range(0, len(content), MAX_CHUNK)] or [b""]
    if len(pieces) > MAX_CHUNKS:
        raise FrameError("message too long for {} chunks".format(MAX_CHUNKS))
    head = MAGIC + bytes([VERSION, TYPE_DATA]) + struct.pack(">I", msg_id & 0xFFFFFFFF)
    return [head + bytes([seq, len(pieces)]) + piece for seq, piece in enumerate(pieces)]


def receipt(msg_id: int, missing=()) -> bytes:
    missing = sorted(set(missing))[: MAX_PAYLOAD - HEADER]
    status = STATUS_MISSING if missing else STATUS_COMPLETE
    head = MAGIC + bytes([VERSION, TYPE_RECEIPT]) + struct.pack(">I", msg_id & 0xFFFFFFFF)
    return head + bytes([status, len(missing)]) + bytes(missing)


class Reassembler:
    """Collects DATA frames per (sender node, msg_id). Duplicates (a resent piece) are ignored,
    and a completed set is remembered for DROP_S so a late duplicate re-sends the receipt
    instead of delivering the message twice."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.sets = {}
        self.done = {}

    def add(self, sender: int, frame: dict, channel=None):
        """(content, first_time) when this frame completes its set: first_time False for a
        duplicate of a set already delivered. None while pieces are still missing."""
        now = self.clock()
        self._expire(now)
        key = (sender, frame["msg_id"])
        if key in self.done:
            self.done[key] = now
            return b"", False
        entry = self.sets.get(key)
        if entry is None or entry["total"] != frame["total"]:
            if len(self.sets) >= MAX_SETS:
                oldest = min(self.sets, key=lambda k: self.sets[k]["last"])
                del self.sets[oldest]
            entry = {"total": frame["total"], "parts": {}, "last": now, "nagged": False, "channel": channel}
            self.sets[key] = entry
        entry["parts"].setdefault(frame["seq"], frame["data"])
        entry["last"] = now
        if len(entry["parts"]) < entry["total"]:
            return None
        del self.sets[key]
        self.done[key] = now
        return b"".join(entry["parts"][i] for i in range(entry["total"])), True

    def stalled(self):
        """[(sender, msg_id, missing seqs, channel)] for sets idle MISSING_AFTER_S that haven't been asked
        for yet; each set is reported once."""
        now = self.clock()
        self._expire(now)
        out = []
        for (sender, msg_id), entry in self.sets.items():
            if not entry["nagged"] and now - entry["last"] >= MISSING_AFTER_S:
                entry["nagged"] = True
                missing = [i for i in range(entry["total"]) if i not in entry["parts"]]
                out.append((sender, msg_id, missing, entry["channel"]))
        return out

    def _expire(self, now):
        for store, field in ((self.sets, "last"), (self.done, None)):
            for key in [k for k, v in store.items() if now - (v[field] if field else v) > DROP_S]:
                del store[key]
