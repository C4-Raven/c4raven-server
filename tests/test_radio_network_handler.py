"""Network page, handler side (raven/eud_handler/EudHandler.py): last_ip, connected_since
and connect events, radio networks from the database (cache + "__radio_networks__" broadcast),
the batched message rate, the server-initiated TAK ping and the plain disconnect.

Uses the minimal app and socket-less handlers from tests/test_eud_stream_auth.py and
tests/test_sec_dev_eud.py."""

import json
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from bs4 import BeautifulSoup
from lxml import etree

from raven.eud_handler import EudHandler as eud_module
from raven.eud_handler.EudHandler import EudHandler
from raven.extensions import db
from raven.models.AuditEvent import AuditEvent  # noqa: F401 (create_all needs the table)
from raven.models.EUD import EUD
from raven.models.EUDConnectEvent import EUDConnectEvent
from raven.models.RadioNetwork import RadioNetwork
from tests.test_eud_stream_auth import app  # noqa: F401 (app is a fixture)
from tests.test_sec_dev_eud import _Handler

T = "2026-12-10T10:00:00.000Z"
PING_ID = "0123456789abcdef0123456789abcdef"
REPLY_TO = "amq.gen-radio-reply"


@pytest.fixture(autouse=True)
def _fresh_radio_networks():
    eud_module.invalidate_radio_networks()
    yield
    eud_module.invalidate_radio_networks()


def _sa(uid, callsign, platform="ATAK-CIV"):
    return (
        f'<event version="2.0" uid="{uid}" type="a-f-G-U-C" how="m-g" time="{T}" start="{T}" '
        f'stale="{T}"><point lat="1" lon="2" hae="0" ce="9" le="9"/><detail>'
        f'<takv device="Pixel" os="34" platform="{platform}" version="5.6"/>'
        f'<contact callsign="{callsign}" endpoint="*:-1:stcp"/></detail></event>'
    )


def _ping_event(uid, cot_type="t-x-c-t"):
    return (
        f'<event version="2.0" uid="{uid}" type="{cot_type}" how="h-g-i-g-o" time="{T}" start="{T}" '
        f'stale="{T}"><point lat="0" lon="0" hae="0" ce="9999999" le="9999999"/><detail/></event>'
    )


class _Socket:
    def __init__(self):
        self.sent = []
        self.shut = False

    def sendall(self, data):
        self.sent.append(data.decode())

    def shutdown(self, how):
        self.shut = True

    def close(self):
        pass


class _Live(_Handler):
    """A plain-TCP connection with a fake socket; records what it publishes to RabbitMQ."""

    is_ssl = False

    def __init__(self, app, ip="10.20.3.4"):
        super().__init__(app)
        self.client_address = (ip, 40000)
        self.request = _Socket()
        self.rabbit = []
        self.accepted_at = datetime.now(timezone.utc)

    def _publish(self, exchange, routing_key, body, expiration=None):
        self.rabbit.append((exchange, routing_key, json.loads(body)))

    def _publish_eud_update(self, skip_sid):
        pass

    def really_close(self):
        EudHandler.close_connection(self)

    def replies(self):
        return [body for exchange, key, body in self.rabbit if exchange == "" and key == REPLY_TO]


def _network(app, name, cidr):
    with app.app_context():
        row = RadioNetwork(name=name, cidr=cidr)
        db.session.add(row)
        db.session.commit()
        return row.id


def _drop_network(app, network_id):
    with app.app_context():
        db.session.delete(db.session.get(RadioNetwork, network_id))
        db.session.commit()


def _row(app, uid):
    with app.app_context():
        eud = db.session.query(EUD).filter_by(uid=uid).one_or_none()
        if eud is None:
            return None
        return SimpleNamespace(**{c.name: getattr(eud, c.name) for c in EUD.__table__.columns})


def _events(app, uid=None):
    with app.app_context():
        query = db.session.query(EUDConnectEvent)
        if uid:
            query = query.filter_by(eud_uid=uid)
        return query.count()


def _registered(app, uid="RADIO-1", callsign="RADIO 1", ip="10.20.3.4"):
    h = _Live(app, ip)
    h.handle_cot(_sa(uid, callsign))
    assert h.uid == uid
    return h


def _wait_for(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


# ---------------------------------------------------------------- connect / disconnect


def test_registration_records_ip_connected_since_and_a_connect_event(app):
    h = _registered(app, ip="::ffff:10.20.3.4")
    row = _row(app, "RADIO-1")
    assert row.last_ip == "10.20.3.4"  # IPv4-mapped unwrapped
    assert row.connected_since is not None
    assert row.last_status == "Connected"
    assert _events(app, "RADIO-1") == 1
    # Only once per connection, not per event
    h.handle_cot(_sa("RADIO-1", "RADIO 1"))
    assert _events(app, "RADIO-1") == 1
    # A reconnect is another event
    _registered(app)
    assert _events(app, "RADIO-1") == 2


def test_connect_events_older_than_an_hour_are_pruned(app):
    _registered(app, uid="OLD-1", callsign="OLD 1")
    with app.app_context():
        old = datetime.now(timezone.utc) - timedelta(hours=2)
        db.session.add(EUDConnectEvent(eud_uid="OLD-1", at=old))
        db.session.add(EUDConnectEvent(eud_uid="OLD-1", at=old))
        db.session.commit()
    assert _events(app, "OLD-1") == 3
    _registered(app)  # any new connection prunes
    assert _events(app, "OLD-1") == 1
    assert _events(app, "RADIO-1") == 1


def test_a_failing_connect_event_does_not_break_registration(app, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("no table")

    monkeypatch.setattr(EUDConnectEvent, "__init__", broken)
    h = _registered(app)
    assert _row(app, "RADIO-1").last_status == "Connected"
    assert h.uid == "RADIO-1"


def test_disconnect_ends_the_connection_but_keeps_the_ip(app):
    h = _registered(app)
    h.really_close()
    row = _row(app, "RADIO-1")
    assert row.last_status == "Disconnected"
    assert row.connected_since is None and row.msg_rate_per_min is None
    assert row.last_ip == "10.20.3.4"


def test_older_connection_closing_leaves_the_newer_ones_connected_since(app):
    old = _registered(app)
    new = _Live(app)
    new.accepted_at = old.accepted_at + timedelta(seconds=5)
    new.handle_cot(_sa("RADIO-1", "RADIO 1"))
    old.really_close()
    assert _row(app, "RADIO-1").connected_since is not None


def test_restored_status_restores_connected_since(app):
    h = _registered(app)
    with app.app_context():
        db.session.query(EUD).filter_by(uid="RADIO-1").update({"last_status": "Disconnected", "connected_since": None})
        db.session.commit()
    h.restore_connected_status()
    row = _row(app, "RADIO-1")
    assert row.last_status == "Connected" and row.connected_since is not None


def test_plain_disconnect_closes_and_marks_the_device_offline(app):
    h = _registered(app)
    h.on_control_message(None, None, None, json.dumps({"action": "disconnect", "uid": "RADIO-1"}))
    assert h.request.shut and h.superseded and h.admin_disconnected
    h.really_close()  # what the handler thread does when recv() ends
    row = _row(app, "RADIO-1")
    assert row.last_status == "Disconnected" and row.connected_since is None


def test_plain_disconnect_does_not_touch_a_device_already_back(app):
    h = _registered(app)
    h.on_control_message(None, None, None, json.dumps({"action": "disconnect", "uid": "RADIO-1"}))
    back = _Live(app)
    back.accepted_at = h.accepted_at + timedelta(seconds=3)
    back.handle_cot(_sa("RADIO-1", "RADIO 1"))
    h.really_close()
    row = _row(app, "RADIO-1")
    assert row.last_status == "Connected" and row.connected_since is not None


def test_disconnect_for_another_device_is_ignored(app):
    h = _registered(app)
    h.on_control_message(None, None, None, json.dumps({"action": "disconnect", "uid": "OTHER"}))
    assert not h.request.shut and not h.admin_disconnected


# ---------------------------------------------------------------- radio networks


def test_narrowest_network_wins_at_registration(app):
    _network(app, "Wide", "10.0.0.0/8")
    mesh = _network(app, "Mesh", "10.20.0.0/16")
    _registered(app)
    row = _row(app, "RADIO-1")
    assert row.radio_network_id == mesh and row.radio_network == "10.20.0.0/16"


def test_networks_are_cached_for_the_ttl(app):
    with app.app_context():
        assert eud_module.radio_networks() == []
    _network(app, "Mesh", "10.20.0.0/16")
    with app.app_context():
        assert eud_module.radio_networks() == []  # cached
        eud_module._radio_networks_cache["loaded_at"] -= eud_module.RADIO_NETWORKS_TTL + 1
        assert [n["cidr"] for n in eud_module.radio_networks()] == ["10.20.0.0/16"]


def test_networks_read_error_keeps_the_cached_copy(app, monkeypatch):
    with app.app_context():
        assert eud_module.radio_networks() == []

    def broken(*args, **kwargs):
        raise RuntimeError("database gone")

    with app.app_context():
        monkeypatch.setattr(db.session, "execute", broken)
        assert eud_module.radio_networks(force=True) == []
        eud_module.invalidate_radio_networks()
        assert eud_module.radio_networks(force=True) is None


def test_unreadable_networks_leave_the_rows_network_alone(app, monkeypatch):
    monkeypatch.setattr(eud_module, "radio_networks", lambda force=False: None)
    h = _Live(app)
    with app.app_context():
        facts = h.connection_facts()
    assert facts["connection_transport"] == "tcp"
    assert "radio_network" not in facts and "radio_network_id" not in facts


def test_broadcast_reclassifies_a_live_connection(app):
    h = _registered(app)
    assert _row(app, "RADIO-1").radio_network_id is None
    mesh = _network(app, "Mesh", "10.20.0.0/16")  # the process' cache still says "none"
    h.on_control_message(None, None, None, json.dumps({"action": "radio_networks_changed"}))
    row = _row(app, "RADIO-1")
    assert row.radio_network_id == mesh and row.radio_network == "10.20.0.0/16"

    narrow = _network(app, "Gateway", "10.20.3.4/32")
    h.on_control_message(None, None, None, json.dumps({"action": "radio_networks_changed"}))
    assert _row(app, "RADIO-1").radio_network_id == narrow

    _drop_network(app, narrow)
    _drop_network(app, mesh)
    h.on_control_message(None, None, None, json.dumps({"action": "radio_networks_changed"}))
    row = _row(app, "RADIO-1")
    assert row.radio_network_id is None and row.radio_network is None


def test_broadcast_leaves_superseded_and_closed_connections_alone(app):
    h = _registered(app)
    _network(app, "Mesh", "10.20.0.0/16")
    h.superseded = True
    h.on_control_message(None, None, None, json.dumps({"action": "radio_networks_changed"}))
    assert _row(app, "RADIO-1").radio_network_id is None
    h.superseded = False
    h._closed = True
    assert h.reclassify_radio_network(force=True) is False
    assert _row(app, "RADIO-1").radio_network_id is None


def test_reclassify_never_writes_a_newer_connections_row(app):
    old = _registered(app)
    new = _Live(app, ip="192.0.2.50")
    new.accepted_at = old.accepted_at + timedelta(seconds=5)
    new.handle_cot(_sa("RADIO-1", "RADIO 1"))
    _network(app, "Mesh", "10.20.0.0/16")
    old.on_control_message(None, None, None, json.dumps({"action": "radio_networks_changed"}))
    assert _row(app, "RADIO-1").radio_network_id is None


def test_control_queue_is_bound_to_the_radio_networks_key(app):
    class Channel:
        is_open = True

        def __init__(self):
            self.binds = []

        def queue_declare(self, queue, **kwargs):
            pass

        def queue_bind(self, exchange, queue, routing_key):
            self.binds.append((exchange, queue, routing_key))

        def basic_consume(self, queue, on_message_callback, auto_ack):
            return f"tag-{queue}"

        def basic_publish(self, **kwargs):
            pass

    h = _Live(app)
    h.uid, h.callsign, h.conn_token = "RADIO-1", "RADIO 1", "tok"
    h.rabbit_channel = Channel()
    h._setup_queues()
    control = "ctl.RADIO-1.tok"
    assert ("eud_control", control, "RADIO-1") in h.rabbit_channel.binds
    assert ("eud_control", control, eud_module.RADIO_NETWORKS_KEY) in h.rabbit_channel.binds


# ---------------------------------------------------------------- message rate


class _Clock:
    def __init__(self, start=1000.0):
        self.now = start

    def __call__(self):
        return self.now


def test_message_rate_is_a_rolling_minute_written_in_batches(app, monkeypatch):
    clock = _Clock()
    monkeypatch.setattr(eud_module.time, "monotonic", clock)
    h = _registered(app)  # the registering event counts
    for _ in range(9):
        h.handle_cot(_sa("RADIO-1", "RADIO 1"))
    # Nothing is written per message
    assert _row(app, "RADIO-1").msg_rate_per_min is None
    h.flush_msg_rates(now=int(clock.now))
    assert _row(app, "RADIO-1").msg_rate_per_min == 10.0

    clock.now += 40
    for _ in range(5):
        h.handle_cot(_sa("RADIO-1", "RADIO 1"))
    h.flush_msg_rates(now=int(clock.now))
    assert _row(app, "RADIO-1").msg_rate_per_min == 15.0

    clock.now += 30  # the first ten are now over a minute old
    h.flush_msg_rates(now=int(clock.now))
    assert _row(app, "RADIO-1").msg_rate_per_min == 5.0

    clock.now += 61
    h.flush_msg_rates(now=int(clock.now))
    assert _row(app, "RADIO-1").msg_rate_per_min == 0.0


def test_unchanged_rate_is_not_written_again(app, monkeypatch):
    h = _registered(app)
    now = int(time.monotonic())
    h.flush_msg_rates(now=now)
    assert _row(app, "RADIO-1").msg_rate_per_min == 1.0
    with app.app_context():
        db.session.query(EUD).filter_by(uid="RADIO-1").update({"msg_rate_per_min": 99.0})
        db.session.commit()
    h.flush_msg_rates(now=now)
    assert _row(app, "RADIO-1").msg_rate_per_min == 99.0  # no write: the value didn't change


def test_relayed_devices_get_their_own_rate_only_while_relayed_by_this_gateway(app):
    gw = _registered(app, uid="GW-1", callsign="GW")
    with app.app_context():
        db.session.add(EUD(uid="RELAYED-1", callsign="R1", last_status="Connected"))
        db.session.add(EUD(uid="DIRECT-1", callsign="D1", last_status="Connected", connection_transport="tls"))
        db.session.commit()
    for _ in range(3):
        gw.handle_cot(_sa("RELAYED-1", "R1"))
    gw.handle_cot(_sa("DIRECT-1", "D1"))  # an echo of a device with its own live connection
    gw.flush_msg_rates(now=int(time.monotonic()))
    assert _row(app, "RELAYED-1").relayed_by == "GW"
    assert _row(app, "RELAYED-1").msg_rate_per_min == 3.0
    assert _row(app, "DIRECT-1").msg_rate_per_min is None
    assert _row(app, "GW-1").msg_rate_per_min == 5.0
    # The gateway goes: its relayed devices' rates go with it
    gw.really_close()
    assert _row(app, "RELAYED-1").msg_rate_per_min is None
    assert _row(app, "GW-1").msg_rate_per_min is None


def test_rate_is_not_written_by_a_superseded_or_unregistered_connection(app):
    h = _Live(app)
    h.handle_cot(_ping_event("RADIO-1-ping"))
    h.flush_msg_rates()  # no uid yet: nothing to write, no error
    h = _registered(app)
    h.superseded = True
    h.flush_msg_rates()
    assert _row(app, "RADIO-1").msg_rate_per_min is None


def test_udp_counts_nothing(app):
    from tests.test_eud_udp import _udp_handler

    h = _udp_handler(app, _sa("U-1", "U"))
    h.count_message(BeautifulSoup(_sa("U-1", "U"), "xml").find("event"))
    assert "_rate_buckets" not in h.__dict__


# ---------------------------------------------------------------- TAK ping


def _ping(h, uid="RADIO-1", ping_id=PING_ID, reply_to=REPLY_TO):
    h.on_control_message(
        None, None, None, json.dumps({"action": "tak_ping", "uid": uid, "ping_id": ping_id, "reply_to": reply_to})
    )


def _server_pings(h):
    return [s for s in h.request.sent if "raven-ping-" in s]


def test_ping_cot_is_well_formed():
    now = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
    cot = eud_module.tak_ping_cot(PING_ID, now)
    event = etree.fromstring(cot.encode())
    assert event.get("uid") == f"raven-ping-{PING_ID}"
    assert event.get("type") == "t-x-c-t" and event.get("how") == "h-g-i-g-o"
    assert event.get("time") == event.get("start") == "2026-12-10T12:00:00.0000Z"
    assert event.get("stale") == "2026-12-10T12:00:20.0000Z"
    point = event.find("point")
    assert point.get("ce") == "9999999" and event.find("detail") is not None


def test_client_echoing_the_server_ping_gets_no_second_echo(app):
    h = _registered(app)
    h.published.clear()
    _ping(h)
    assert _wait_for(lambda: len(_server_pings(h)) == 1)
    echo = h.request.sent[0]
    # The client echoes the server's ping back, exactly as the server answers a client's ping
    h.handle_cot(echo)
    assert _wait_for(lambda: h.replies())
    reply = h.replies()[0]
    assert reply["ping_id"] == PING_ID and reply["outcome"] == "pong"
    assert isinstance(reply["rtt_ms"], int) and reply["rtt_ms"] >= 0
    assert reply["at"].endswith("Z")
    # Exactly one write on the socket (the ping); the echo was swallowed, not published
    assert len(h.request.sent) == 1
    assert h.published == []
    # A late duplicate of the echo is swallowed too: still no reply on the wire
    h.handle_cot(echo)
    h.handle_cot(_ping_event(f"raven-ping-{PING_ID}", "t-x-c-t-r"))
    assert len(h.request.sent) == 1 and h.published == []
    assert len(h.replies()) == 1


def test_ping_reply_type_tak_r_counts_as_pong(app):
    h = _registered(app)
    _ping(h)
    assert _wait_for(lambda: _server_pings(h))
    h.handle_cot(_ping_event(f"raven-ping-{PING_ID}", "t-x-c-t-r"))
    assert _wait_for(lambda: h.replies())
    assert h.replies()[0]["outcome"] == "pong"


def test_late_echo_with_no_ping_pending_is_swallowed(app):
    h = _registered(app)
    h.handle_cot(_ping_event("raven-ping-ffffffffffffffffffffffffffffffff"))
    assert h.request.sent == [] and h.published == ["RADIO-1"]  # only the registration


def test_clients_own_ping_is_still_answered_and_counts_as_traffic(app, monkeypatch):
    monkeypatch.setattr(eud_module, "TAK_PING_TIMEOUT", 0.3)
    h = _registered(app)
    _ping(h)
    assert _wait_for(lambda: _server_pings(h))
    h.handle_cot(_ping_event("RADIO-1-ping"))  # the client's keepalive
    assert any('uid="RADIO-1-ping"' in s for s in h.request.sent)  # echoed as always
    assert _wait_for(lambda: h.replies())
    reply = h.replies()[0]
    assert reply["outcome"] == "traffic" and reply["rtt_ms"] is None


def test_other_traffic_during_the_wait_is_traffic(app, monkeypatch):
    monkeypatch.setattr(eud_module, "TAK_PING_TIMEOUT", 0.3)
    h = _registered(app)
    _ping(h)
    assert _wait_for(lambda: _server_pings(h))
    h.handle_cot(_sa("RADIO-1", "RADIO 1"))
    assert _wait_for(lambda: h.replies())
    assert h.replies()[0]["outcome"] == "traffic"


def test_silence_is_none(app, monkeypatch):
    monkeypatch.setattr(eud_module, "TAK_PING_TIMEOUT", 0.2)
    h = _registered(app)
    _ping(h)
    assert _wait_for(lambda: h.replies())
    reply = h.replies()[0]
    assert reply == {"ping_id": PING_ID, "outcome": "none", "rtt_ms": None, "at": reply["at"]}
    assert "_tak_pings" in h.__dict__ and h.__dict__["_tak_pings"] == {}


def test_traffic_before_the_ping_does_not_count(app, monkeypatch):
    monkeypatch.setattr(eud_module, "TAK_PING_TIMEOUT", 0.2)
    h = _registered(app)
    h.handle_cot(_sa("RADIO-1", "RADIO 1"))
    _ping(h)
    assert _wait_for(lambda: h.replies())
    assert h.replies()[0]["outcome"] == "none"


def test_send_failure_is_none_straight_away(app):
    h = _registered(app)

    def broken(data):
        raise OSError("broken pipe")

    h.request.sendall = broken
    _ping(h)
    assert _wait_for(lambda: h.replies(), timeout=1.0)
    assert h.replies()[0]["outcome"] == "none" and h.replies()[0]["reason"] == "send_failed"


def test_invalid_pings_are_ignored(app):
    h = _registered(app)
    _ping(h, ping_id='x" type="b-t-f')  # never interpolated into the CoT
    _ping(h, ping_id=PING_ID.upper())
    _ping(h, ping_id=None)
    _ping(h, reply_to=None)
    _ping(h, reply_to="bad queue/name")
    _ping(h, uid="SOMEONE-ELSE")
    time.sleep(0.1)
    assert h.request.sent == [] and h.rabbit == []


def test_superseded_connection_leaves_the_ping_to_the_new_one(app):
    h = _registered(app)
    h.superseded = True
    _ping(h)
    time.sleep(0.1)
    assert h.request.sent == [] and h.rabbit == []


def test_closed_connection_answers_none(app):
    h = _registered(app)
    h.shutdown = True
    _ping(h)
    assert h.replies()[0]["outcome"] == "none" and h.replies()[0]["reason"] == "closed"


def test_udp_is_never_pinged(app):
    from tests.test_eud_udp import _udp_handler

    h = _udp_handler(app, _sa("U-1", "U"))
    published = []
    h._publish = lambda exchange, key, body, expiration=None: published.append(json.loads(body))
    h.uid = "U-1"
    h.start_tak_ping({"action": "tak_ping", "uid": "U-1", "ping_id": PING_ID, "reply_to": REPLY_TO})
    assert published[0]["outcome"] == "none" and published[0]["reason"] == "udp"


def test_duplicate_and_too_many_pings(app, monkeypatch):
    monkeypatch.setattr(eud_module, "TAK_PING_TIMEOUT", 0.5)
    monkeypatch.setattr(eud_module, "TAK_PING_MAX_PENDING", 2)
    h = _registered(app)
    _ping(h)
    _ping(h)  # the same ping delivered twice: sent once
    _ping(h, ping_id="1" * 32)
    _ping(h, ping_id="2" * 32)  # over the cap
    assert _wait_for(lambda: len(_server_pings(h)) == 2)
    busy = [r for r in h.replies() if r.get("reason") == "busy"]
    assert [r["ping_id"] for r in busy] == ["2" * 32]
    assert _wait_for(lambda: len(h.replies()) == 3)
