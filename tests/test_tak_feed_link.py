"""raven-tak-feed against an in-process TLS stand-in for TAK's streaming port: inbound events
reach RabbitMQ in EudHandler's shape, outbound sends carry <marti> dests, pings, reconnects,
the status file and echo suppression."""

import json
import threading
import types
from datetime import datetime, timedelta, timezone

import pytest
from bs4 import BeautifulSoup
from lxml import etree
from sqlalchemy import select

from raven.extensions import db
from raven.functions import iso8601_string_from_datetime
from raven.models.EUD import EUD
from raven.tak import feed as feed_module
from raven.tak.feed import TakFeed, read_status
from tests.tak_fake import FakeTak, envelope
from tests.tak_stream_fake import FakeBroker, FakeTakStream, make_certs

wait_for = FakeTakStream.wait_for


def _times(minutes=5):
    now = datetime.now(timezone.utc)
    return iso8601_string_from_datetime(now), iso8601_string_from_datetime(now + timedelta(minutes=minutes))


def sa_xml(uid="ANDROID-alpha", callsign="ALPHA", team="Cyan"):
    now, stale = _times()
    return (
        f'<event version="2.0" uid="{uid}" type="a-f-G-U-C" how="m-g" time="{now}" start="{now}" stale="{stale}">'
        '<point lat="51.5" lon="-0.1" hae="10" ce="5" le="5"/><detail>'
        f'<contact callsign="{callsign}" endpoint="*:-1:stcp"/>'
        '<takv device="Pixel 8" platform="ATAK-CIV" os="34" version="5.6.0"/>'
        f'<__group name="{team}" role="Team Member"/><uid Droid="{callsign}"/></detail></event>'
    )


def marker_xml(uid="marker-1", creator="ANDROID-alpha"):
    now, stale = _times()
    return (
        f'<event version="2.0" uid="{uid}" type="a-h-G" how="h-g-i-g-o" time="{now}" start="{now}" stale="{stale}">'
        '<point lat="51.6" lon="-0.2" hae="0" ce="9999999" le="9999999"/><detail>'
        f'<link uid="{creator}" relation="p-p" type="a-f-G-U-C"/><contact callsign="Hostile 1"/></detail></event>'
    )


@pytest.fixture
def certs(tmp_path):
    return make_certs(tmp_path)


@pytest.fixture
def tak(certs):
    server = FakeTakStream(certs).start()
    yield server
    server.stop()


@pytest.fixture
def feed_app(app, certs, tak):
    app.config.update(
        RAVEN_TAK_SERVER_MODE=True,
        RAVEN_TAK_FEED_HOST="127.0.0.1",
        RAVEN_TAK_FEED_PORT=tak.port,
        RAVEN_TAK_ADMIN_CERT=str(certs["client"]),
        RAVEN_TAK_ADMIN_KEY=str(certs["client_key"]),
        RAVEN_TAK_CA_CERT=str(certs["ca"]),
        RAVEN_TAK_FEED_PING_SECONDS=0.3,
        RAVEN_NODE_ID="raven-node",
    )
    return app


@pytest.fixture
def fake_tak():
    fake = FakeTak().install()
    yield fake
    fake.uninstall()


class Running:
    def __init__(self, app):
        self.broker = FakeBroker()
        self.feed = TakFeed(app, self.broker)
        self.thread = threading.Thread(target=self.feed.run, daemon=True)

    def __enter__(self):
        self.thread.start()
        assert wait_for(lambda: self.feed.connected), "feed never connected"
        return self

    def __exit__(self, *exc):
        self.feed.stop()
        self.thread.join(5)


def _published(broker, exchange):
    return broker.messages(exchange)


# ------------------------------------------------------------------------------------- inbound


def test_connects_with_the_admin_cert_and_stays_on_xml(feed_app, tak):
    with Running(feed_app) as running:
        assert wait_for(lambda: running.feed.tak_version == "5.8-RELEASE-69")
        assert tak.peer_cns == ["raven-admin"]
        # Never asks for protobuf
        assert "t-x-takp-q" not in tak.received_text()


def test_inbound_event_published_like_eud_handler(feed_app, tak):
    xml = sa_xml()
    with Running(feed_app) as running:
        tak.send(xml)
        assert wait_for(lambda: _published(running.broker, "cot_parser"))

    # What EudHandler.publish_cot publishes for the same event from the device's own connection
    from raven.eud_handler.EudHandler import EudHandler

    handler = EudHandler.__new__(EudHandler)
    handler.app = feed_app
    handler.uid = "ANDROID-alpha"
    handler.user = None
    handler.rabbit_channel = types.SimpleNamespace(is_open=True)
    expected = []
    handler._publish = lambda exchange, key, body, expiration=None: expected.append((exchange, key, json.loads(body)))
    handler.publish_cot(BeautifulSoup(xml, "xml").find("event"))

    ours = [
        (exchange, key, json.loads(body))
        for exchange, key, body, _headers in running.broker.published
        if exchange in ("firehose", "cot_parser")
    ]
    assert [(e, k, sorted(b)) for e, k, b in ours] == [(e, k, sorted(b)) for e, k, b in expected]
    for (_, _, mine), (_, _, theirs) in zip(ours, expected):
        assert mine["uid"] == theirs["uid"] == "ANDROID-alpha"
        assert mine.get("user_id") == theirs.get("user_id")
        a, b = etree.fromstring(mine["cot"].encode()), etree.fromstring(theirs["cot"].encode())
        assert feed_module.fingerprint(a) == feed_module.fingerprint(b)
        assert a.find("detail/contact").get("callsign") == "ALPHA"
    # Marked as coming from TAK
    assert all(h == {"raven_source": "tak"} for e, _k, _b, h in running.broker.published if e in ("firehose", "cot_parser"))


def test_inbound_sa_records_the_device(feed_app, tak):
    with Running(feed_app) as running:
        tak.send(sa_xml())
        assert wait_for(lambda: _published(running.broker, "flask-socketio"))
        assert "ANDROID-alpha" in running.broker.bound and "ALPHA" in running.broker.bound
    with feed_app.app_context():
        eud = db.session.execute(select(EUD).where(EUD.uid == "ANDROID-alpha")).scalar_one()
        assert (eud.callsign, eud.platform, eud.device, eud.last_status) == ("ALPHA", "ATAK-CIV", "Pixel 8", "Connected")
        assert eud.team.name == "Cyan" and eud.last_rx_at is not None


def test_marker_and_chat_sender_uid(feed_app, tak):
    now, stale = _times()
    chat = (
        f'<event version="2.0" uid="GeoChat.ANDROID-bravo.All Chat Rooms.1" type="b-t-f" how="h-g-i-g-o" '
        f'time="{now}" start="{now}" stale="{stale}"><point lat="0" lon="0" hae="0" ce="9999999" le="9999999"/>'
        '<detail><__chat chatroom="All Chat Rooms" id="All Chat Rooms" senderCallsign="BRAVO">'
        '<chatgrp uid0="ANDROID-bravo" uid1="All Chat Rooms" id="All Chat Rooms"/></__chat>'
        f'<remarks time="{now}">hello</remarks></detail></event>'
    )
    with Running(feed_app) as running:
        tak.send(marker_xml() + chat)
        assert wait_for(lambda: len(_published(running.broker, "cot_parser")) == 2)
    uids = [body["uid"] for _rk, body, _h in _published(running.broker, "cot_parser")]
    assert uids == ["ANDROID-alpha", "ANDROID-bravo"]


def test_split_reads_are_reassembled(feed_app, tak):
    xml = marker_xml()
    with Running(feed_app) as running:
        tak.send(xml[:40])
        tak.send(xml[40:])
        assert wait_for(lambda: _published(running.broker, "cot_parser"))
        assert len(_published(running.broker, "cot_parser")) == 1


# ---------------------------------------------------------------------------------------- pings


def test_pings_tak_and_ignores_control_messages(feed_app, tak):
    with Running(feed_app) as running:
        assert wait_for(lambda: 'type="t-x-c-t"' in tak.received_text())
        assert 'uid="raven-node-ping"' in tak.received_text()
        # A ping from the other side is answered with itself
        now, stale = _times()
        tak.send(
            f'<event version="2.0" uid="takPing" type="t-x-c-t" how="h-g-i-g-o" time="{now}" start="{now}" '
            f'stale="{stale}"><point lat="0" lon="0" hae="0" ce="9999999" le="9999999"/><detail/></event>'
        )
        assert wait_for(lambda: 'uid="takPing"' in tak.received_text())
    # Neither pings, pongs nor the protocol announcement reach RabbitMQ
    assert running.broker.published == []


def test_reconnects_when_tak_stops_answering(feed_app, certs):
    silent = FakeTakStream(certs, pong=False).start()
    feed_app.config["RAVEN_TAK_FEED_PORT"] = silent.port
    try:
        with Running(feed_app):
            # No pong and nothing else for 3 ping intervals: the feed drops and reconnects
            assert wait_for(lambda: silent.accepted >= 2, timeout=15)
    finally:
        silent.stop()


# ------------------------------------------------------------------------------ reconnect/status


def test_reconnects_after_a_drop_and_reports_status(feed_app, tak):
    with Running(feed_app) as running:
        status = read_status(feed_app)
        assert wait_for(lambda: read_status(feed_app)["connected"] is True)
        status = read_status(feed_app)
        assert status["since"] and status["error"] is None and status["updated"]

        tak.drop_clients()
        assert wait_for(lambda: read_status(feed_app)["connected"] is False)
        assert read_status(feed_app)["error"]
        assert read_status(feed_app)["since"] is None

        assert wait_for(lambda: tak.accepted == 2 and running.feed.connected, timeout=15)
        assert wait_for(lambda: read_status(feed_app)["connected"] is True)

        # Still working after the reconnect
        tak.send(marker_xml())
        assert wait_for(lambda: _published(running.broker, "cot_parser"))


def test_status_when_tak_is_unreachable(feed_app, tak):
    tak.stop()
    feed = TakFeed(feed_app, FakeBroker())
    thread = threading.Thread(target=feed.run, daemon=True)
    thread.start()
    try:
        assert wait_for(lambda: "Can't connect" in (read_status(feed_app)["error"] or ""))
        assert read_status(feed_app)["connected"] is False
    finally:
        feed.stop()
        thread.join(5)
    assert set(json.load(open(feed_module.status_path(feed_app)))) == {"connected", "since", "error", "updated"}


def test_read_status_without_a_file(app):
    status = read_status(app)
    assert status["connected"] is False and status["error"]
    # Other modules call it inside a request/app context without passing the app
    with app.app_context():
        assert read_status() == status


def test_read_status_flags_a_feed_that_stopped_reporting(app):
    path = feed_module.status_path(app)
    feed_module.write_status(path, True, since="2026-01-01T00:00:00.0000Z")
    assert read_status(app)["connected"] is True
    # Killed without writing "stopped": the file still says connected, but is old
    with open(path) as f:
        data = json.load(f)
    data["updated"] = "2026-01-01T00:00:00.0000Z"
    with open(path, "w") as f:
        json.dump(data, f)
    status = read_status(app)
    assert status["connected"] is False and "stopped reporting" in status["error"]


def test_outbound_kept_while_tak_is_down(feed_app, tak, fake_tak):
    feed = TakFeed(feed_app, FakeBroker())
    feed.clients = {}
    body = json.dumps({"uid": "raven-node", "cot": marker_xml(uid="queued-1")})
    assert feed.handle_outbound("dms", "ANDROID-x", body) is False
    thread = threading.Thread(target=feed.run, daemon=True)
    thread.start()
    try:
        assert wait_for(lambda: 'uid="queued-1"' in tak.received_text())
    finally:
        feed.stop()
        thread.join(5)


# -------------------------------------------------------------------------------------- outbound


def _sent_events(tak, uid):
    text = tak.received_text()
    events = []
    for chunk in text.split("</event>"):
        start = chunk.find("<event")
        if start >= 0 and (uid is None or f'uid="{uid}"' in chunk):
            events.append(etree.fromstring((chunk[start:] + "</event>").encode()))
    return events


def _dests(event):
    return [dict(d.attrib) for d in event.findall("detail/marti/dest")]


def _subscriptions():
    return envelope(
        [
            {
                "clientUid": "ANDROID-alpha",
                "callsign": "ALPHA",
                "takClient": "ATAK-CIV",
                "takVersion": "5.6.0",
                "team": "Cyan",
                "role": "Team Member",
                "groups": [{"name": "Red", "direction": "IN"}, {"name": "Red", "direction": "OUT"}],
            },
            {
                "clientUid": "ANDROID-bravo",
                "callsign": "BRAVO",
                "groups": [{"name": "Blue", "direction": "OUT"}, {"name": "Red", "direction": "IN"}],
            },
            {
                "clientUid": "ANDROID-charlie",
                "callsign": "CHARLIE",
                "groups": [{"name": "Red", "direction": "OUT", "active": False}, {"name": "__ANON__"}],
            },
        ]
    )


def test_direct_sends_carry_marti_dests(feed_app, tak, fake_tak):
    fake_tak.route("GET", "/Marti/api/subscriptions/all", lambda r: _subscriptions())
    with Running(feed_app) as running:
        assert running.feed.poll_once()
        node = "raven-node"
        running.feed.handle_outbound("dms", "ANDROID-alpha", json.dumps({"uid": node, "cot": marker_xml(uid="dm-uid")}))
        running.feed.handle_outbound("dms", "BRAVO", json.dumps({"uid": node, "cot": marker_xml(uid="dm-callsign")}))
        running.feed.handle_outbound("dms", "SOMEONE", json.dumps({"uid": node, "cot": marker_xml(uid="dm-unknown")}))
        assert wait_for(lambda: _sent_events(tak, "dm-unknown"))
    assert _dests(_sent_events(tak, "dm-uid")[0]) == [{"uid": "ANDROID-alpha"}]
    assert _dests(_sent_events(tak, "dm-callsign")[0]) == [{"callsign": "BRAVO"}]
    assert _dests(_sent_events(tak, "dm-unknown")[0]) == [{"uid": "SOMEONE"}, {"callsign": "SOMEONE"}]


def test_group_sends_reach_only_that_groups_receivers(feed_app, tak, fake_tak):
    fake_tak.route("GET", "/Marti/api/subscriptions/all", lambda r: _subscriptions())
    with Running(feed_app) as running:
        assert running.feed.poll_once()
        node = "raven-node"
        running.feed.handle_outbound("groups", "Red.OUT", json.dumps({"uid": node, "cot": marker_xml(uid="to-red")}))
        running.feed.handle_outbound("groups", "Blue.OUT", json.dumps({"uid": node, "cot": marker_xml(uid="to-blue")}))
        # Not from Raven itself: only TAK's __ANON__ members
        running.feed.handle_outbound(
            "groups", "__ANON__.OUT", json.dumps({"uid": "MESH-1", "cot": marker_xml(uid="to-anon")})
        )
        # Nobody receives Green: nothing is sent (an admin broadcast would reach every group)
        assert running.feed.handle_outbound(
            "groups", "Green.OUT", json.dumps({"uid": node, "cot": marker_xml(uid="to-green")})
        ) is False
        # The sender itself is left out
        running.feed.handle_outbound(
            "groups", "Blue.OUT", json.dumps({"uid": "ANDROID-bravo", "cot": marker_xml(uid="from-bravo")})
        )
        assert wait_for(lambda: _sent_events(tak, "to-anon"))
    assert _dests(_sent_events(tak, "to-red")[0]) == [{"uid": "ANDROID-alpha"}]
    assert _dests(_sent_events(tak, "to-blue")[0]) == [{"uid": "ANDROID-bravo"}]
    assert _dests(_sent_events(tak, "to-anon")[0]) == [{"uid": "ANDROID-charlie"}]
    assert not _sent_events(tak, "to-green") and not _sent_events(tak, "from-bravo")


def test_existing_marti_is_replaced_and_kicks_ignored(feed_app, tak, fake_tak):
    fake_tak.route("GET", "/Marti/api/subscriptions/all", lambda r: _subscriptions())
    with Running(feed_app) as running:
        running.feed.poll_once()
        xml = marker_xml(uid="had-marti").replace(
            "</detail>", '<marti><dest callsign="EVERYONE"/></marti></detail>'
        )
        assert running.feed.handle_outbound("dms", "ANDROID-alpha", json.dumps({"uid": "x", "cot": xml}))
        assert running.feed.handle_outbound("dms", "ANDROID-alpha", json.dumps({"uid": "ANDROID-alpha", "kick": True})) is False
        assert running.feed.handle_outbound("missions", "missions.x", json.dumps({"uid": "x", "cot": marker_xml()})) is False
        assert wait_for(lambda: _sent_events(tak, "had-marti"))
    assert _dests(_sent_events(tak, "had-marti")[0]) == [{"uid": "ANDROID-alpha"}]


def test_no_echo_of_events_received_from_tak(feed_app, tak, fake_tak):
    fake_tak.route("GET", "/Marti/api/subscriptions/all", lambda r: _subscriptions())
    xml = marker_xml(uid="from-tak")
    with Running(feed_app) as running:
        running.feed.poll_once()
        tak.send(xml)
        assert wait_for(lambda: _published(running.broker, "cot_parser"))
        tak.clear()
        # cot_parser routes it back as str(BeautifulSoup event), to the sender's groups and dests
        _rk, body, _h = _published(running.broker, "cot_parser")[0]
        rerouted = str(BeautifulSoup(body["cot"], "xml").find("event"))
        message = json.dumps({"uid": body["uid"], "cot": rerouted})
        assert running.feed.handle_outbound("groups", "Red.OUT", message) is False
        assert running.feed.handle_outbound("groups", "__ANON__.OUT", message) is False
        assert running.feed.handle_outbound("dms", "BRAVO", message) is False
        # Raven's own events still go out
        assert running.feed.handle_outbound(
            "groups", "Red.OUT", json.dumps({"uid": "raven-node", "cot": marker_xml(uid="raven-own")})
        )
        assert wait_for(lambda: _sent_events(tak, "raven-own"))
    assert not _sent_events(tak, "from-tak")


def test_remote_clear_publish_reaches_tak(feed_app, tak, fake_tak):
    from raven import remote_clear

    fake_tak.route("GET", "/Marti/api/subscriptions/all", lambda r: _subscriptions())

    class Channel:
        def __init__(self, feed):
            self.feed = feed

        def basic_publish(self, exchange, routing_key, body, properties=None):
            self.feed.handle_outbound(exchange, routing_key, body)

    with Running(feed_app) as running:
        running.feed.poll_once()
        with feed_app.app_context():
            remote_clear.publish_clear_cot(Channel(running.feed), "ANDROID-alpha", "raven-node")
        assert wait_for(lambda: remote_clear.CLEAR_COT_TYPE in tak.received_text())
    events = [e for e in _sent_events(tak, None) if e.get("type") == remote_clear.CLEAR_COT_TYPE]
    assert _dests(events[0]) == [{"uid": "ANDROID-alpha"}]
