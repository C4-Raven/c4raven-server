"""raven-tak-feed outbound: every Raven producer that used to reach devices through eud_handler
(web map markers/CASEVACs, deletes of old data, Remote Clear, file shares, Meshtastic,
federated traffic re-routed by cot_parser, offline chat) reaches TAK through the feed with
<marti> dests; the euds cache follows TAK's connected clients; nothing in eud_handler listens."""

import contextlib
import json
import time
import types
from datetime import datetime, timezone
from xml.etree import ElementTree as ET

import pika
import pytest
from bs4 import BeautifulSoup
from sqlalchemy import select

from raven.extensions import db
from raven.models.EUD import EUD
from raven.tak import feed as feed_module
from raven.tak.feed import read_status
from tests.tak_fake import envelope
from tests.test_tak_feed_link import (  # noqa: F401 (fixtures)
    Running,
    _dests,
    _sent_events,
    _subscriptions,
    _times,
    certs,
    fake_tak,
    feed_app,
    marker_xml,
    tak,
    wait_for,
)

ALL = [{"uid": "ANDROID-alpha"}, {"uid": "ANDROID-bravo"}, {"uid": "ANDROID-charlie"}]


class FeedChannel:
    """A pika channel whose publishes go straight to the feed's outbound handler."""

    def __init__(self, feed):
        self.feed = feed
        self.other = []

    def basic_publish(self, exchange, routing_key, body, properties=None, mandatory=False):
        if exchange in ("groups", "dms"):
            self.feed.handle_outbound(exchange, routing_key, body)
        else:
            self.other.append((exchange, routing_key, body))

    def exchange_declare(self, *args, **kwargs):
        pass

    def confirm_delivery(self):
        pass

    def close(self):
        pass

    is_open = True


@pytest.fixture
def running(feed_app, tak, fake_tak):
    fake_tak.route("GET", "/Marti/api/subscriptions/all", lambda r: _subscriptions())
    with Running(feed_app) as running:
        assert running.feed.poll_once()
        yield running


@pytest.fixture
def pika_to_feed(monkeypatch, running):
    """pika.BlockingConnection everywhere -> the running feed."""
    channel = FeedChannel(running.feed)

    class Connection:
        def __init__(self, *args, **kwargs):
            pass

        def channel(self):
            return channel

        def close(self):
            pass

        is_open = True

    monkeypatch.setattr(pika, "BlockingConnection", Connection)
    return channel


def _one(tak, uid, timeout=5):
    assert wait_for(lambda: _sent_events(tak, uid), timeout=timeout), f"{uid} never reached TAK"
    return _sent_events(tak, uid)


# ------------------------------------------------------------------------------- web UI producers


def test_web_map_marker_reaches_every_connected_client(feed_app, tak, running, pika_to_feed):
    from raven.blueprints.raven_api.api import route_cot

    # A web admin with no Raven groups: Raven routes it to __ANON__, the feed to everyone
    with feed_app.app_context():
        route_cot(marker_xml(uid="web-marker", creator="raven-node"), types.SimpleNamespace(id=987654))
    assert _dests(_one(tak, "web-marker")[0]) == ALL


def test_old_data_deletes_reach_tak(feed_app, tak, running):
    from raven.blueprints import scheduled_jobs

    channel = FeedChannel(running.feed)
    groups = [types.SimpleNamespace(name="__ANON__"), types.SimpleNamespace(name="Blue")]
    scheduled_jobs._publish_delete(channel, feed_app, groups, "old-marker", "a-h-G")
    assert wait_for(lambda: len([e for e in _sent_events(tak, None) if e.get("type") == "t-x-d-d"]) == 2)
    deletes = [e for e in _sent_events(tak, None) if e.get("type") == "t-x-d-d"]
    assert all(e.find("detail/link").get("uid") == "old-marker" for e in deletes)
    assert [_dests(e) for e in deletes] == [ALL, [{"uid": "ANDROID-bravo"}]]
    assert [ex for ex, _rk, _b in channel.other] == ["firehose"]


def test_file_share_dm_reaches_tak(tak, running):
    channel = FeedChannel(running.feed)
    now, stale = _times()
    share = (
        f'<event version="2.0" uid="share-1" type="b-f-t-r" how="h-e" time="{now}" start="{now}" stale="{stale}">'
        '<point lat="0" lon="0" hae="0" ce="9999999" le="9999999"/><detail>'
        '<fileshare filename="pkg.zip" senderUrl="https://x/Marti/sync/content?hash=abc" sizeInBytes="10" '
        'sha256="abc" senderUid="raven-node" senderCallsign="Raven" name="pkg"/></detail></event>'
    )
    channel.basic_publish("dms", "ANDROID-bravo", json.dumps({"uid": "raven-node", "cot": share}))
    assert _dests(_one(tak, "share-1")[0]) == [{"uid": "ANDROID-bravo"}]


def test_queued_remote_clear_is_sent_and_stamped(feed_app, tak, running):
    from raven import remote_clear
    from raven.models.PendingClearCommand import PendingClearCommand

    with feed_app.app_context():
        db.session.add(
            PendingClearCommand(
                eud_uid="ANDROID-bravo",
                clearmaps=True,
                requested_by="admin",
                requested_at=datetime.now(timezone.utc).replace(tzinfo=None),
            )
        )
        db.session.add(
            PendingClearCommand(
                eud_uid="ANDROID-offline", requested_at=datetime.now(timezone.utc).replace(tzinfo=None)
            )
        )
        db.session.commit()
    assert running.feed.poll_once()
    assert wait_for(lambda: remote_clear.CLEAR_COT_TYPE in tak.received_text())
    clears = [e for e in _sent_events(tak, None) if e.get("type") == remote_clear.CLEAR_COT_TYPE]
    assert len(clears) == 1 and _dests(clears[0]) == [{"uid": "ANDROID-bravo"}]
    assert clears[0].find(f"detail/{remote_clear.CLEAR_DETAIL}").get("clearmaps") == "true"
    with feed_app.app_context():
        rows = {r.eud_uid: r.delivered_at for r in db.session.execute(select(PendingClearCommand)).scalars()}
    assert rows["ANDROID-bravo"] is not None and rows["ANDROID-offline"] is None
    # Sent once only
    tak.clear()
    assert running.feed.poll_once()
    assert remote_clear.CLEAR_COT_TYPE not in tak.received_text()


# ------------------------------------------------------------------------------ other producers


def _meshtastic(feed_app, channel):
    from raven.controllers.meshtastic_controller import MeshtasticController

    controller = MeshtasticController.__new__(MeshtasticController)
    controller.context = types.SimpleNamespace(app=feed_app)
    controller.meshtastic_devices = {}
    controller.node_names = {}
    controller.rabbit_channel = channel
    controller.logger = feed_module.logger
    return controller


def test_meshtastic_traffic_reaches_its_tak_group(feed_app, tak, running, monkeypatch):
    from raven.controllers import meshtastic_controller

    feed_app.config["RAVEN_MESHTASTIC_GROUP"] = "Red"
    channel = FeedChannel(running.feed)
    controller = _meshtastic(feed_app, channel)
    now, stale = _times()
    event = ET.fromstring(
        f'<event version="2.0" uid="!mesh01" type="a-f-G-U-C" how="m-g" time="{now}" start="{now}" '
        f'stale="{stale}"><point lat="1" lon="2" hae="0" ce="9" le="9"/><detail>'
        '<contact callsign="MESH01"/></detail></event>'
    )
    monkeypatch.setattr(controller, "protobuf_to_cot", lambda *args: event)
    controller._convert_and_publish(object(), "!mesh01", "all", meshtastic_controller.PortNum.POSITION_APP)
    # Red's only receiver in TAK is alpha
    assert _dests(_one(tak, "!mesh01")[0]) == [{"uid": "ANDROID-alpha"}]
    assert [ex for ex, _rk, _b in channel.other] == ["firehose"]


def test_ungrouped_traffic_from_others_goes_to_anon_and_configured_groups(feed_app, tak, fake_tak):
    fake_tak.route("GET", "/Marti/api/subscriptions/all", lambda r: _subscriptions())
    feed_app.config["RAVEN_TAK_FEED_ANON_GROUPS"] = "Blue, "
    with Running(feed_app) as running:
        assert running.feed.poll_once()
        body = json.dumps({"uid": "FED-device", "cot": marker_xml(uid="fed-anon", creator="FED-device")})
        assert running.feed.handle_outbound("groups", "__ANON__.OUT", body)
        events = _one(tak, "fed-anon")
    # charlie is in TAK's __ANON__, bravo receives Blue; alpha neither
    assert _dests(events[0]) == [{"uid": "ANDROID-bravo"}, {"uid": "ANDROID-charlie"}]


def test_federated_dm_routed_by_cot_parser_reaches_tak(feed_app, tak, running):
    from raven.cot_parser.cot_parser import CoTController

    controller = CoTController.__new__(CoTController)
    controller.context = types.SimpleNamespace(app=feed_app)
    controller.rabbit_channel = FeedChannel(running.feed)
    now, stale = _times()
    xml = (
        f'<event version="2.0" uid="GeoChat.FED-1.BRAVO.x1" type="b-t-f" how="h-g-i-g-o" time="{now}" '
        f'start="{now}" stale="{stale}"><point lat="0" lon="0" hae="0" ce="9999999" le="9999999"/><detail>'
        '<__chat chatroom="BRAVO" id="ANDROID-bravo" senderCallsign="FEDONE"><chatgrp uid0="FED-1" '
        'uid1="ANDROID-bravo" id="ANDROID-bravo"/></__chat><marti><dest callsign="BRAVO"/></marti>'
        f'<remarks time="{now}">hi</remarks></detail></event>'
    )
    controller.route_cot(BeautifulSoup(xml, "xml").find("event"), "FED-1", None)
    assert _dests(_one(tak, "GeoChat.FED-1.BRAVO.x1")[0]) == [{"callsign": "BRAVO"}]


def test_offline_direct_chat_delivered_when_the_device_connects(feed_app, tak, fake_tak):
    from raven.models.OfflineChatMessage import OfflineChatMessage

    now, stale = _times(minutes=60)
    chat = (
        f'<event version="2.0" uid="GeoChat.X.ALPHA.1" type="b-t-f" how="h-g-i-g-o" time="{now}" start="{now}" '
        f'stale="{stale}"><point lat="0" lon="0" hae="0" ce="9999999" le="9999999"/><detail><__chat '
        'chatroom="ALPHA" id="ANDROID-alpha" senderCallsign="X"><chatgrp uid0="X" uid1="ANDROID-alpha" '
        f'id="ANDROID-alpha"/></__chat><marti><dest callsign="ALPHA"/></marti><remarks time="{now}">later</remarks>'
        "</detail></event>"
    )
    created = datetime.now(timezone.utc).replace(tzinfo=None)
    with feed_app.app_context():
        db.session.add(
            OfflineChatMessage(
                recipient_uid="ANDROID-alpha", sender_uid="X", message_uid="GeoChat.X.ALPHA.1", xml=chat, created_at=created
            )
        )
        db.session.add(
            OfflineChatMessage(
                recipient_uid="ANDROID-alpha",
                sender_uid="X",
                message_uid="GeoChat.X.Cyan.2",
                xml=chat.replace("GeoChat.X.ALPHA.1", "GeoChat.X.Cyan.2"),
                read_groups="[]",
                created_at=created,
            )
        )
        db.session.commit()
    fake_tak.route("GET", "/Marti/api/subscriptions/all", lambda r: _subscriptions())
    with Running(feed_app) as running:
        assert running.feed.poll_once()
        events = _one(tak, "GeoChat.X.ALPHA.1")
    assert _dests(events[0]) == [{"uid": "ANDROID-alpha"}]
    # Team chat is TAK's business: left queued, not sent
    assert not _sent_events(tak, "GeoChat.X.Cyan.2")
    with feed_app.app_context():
        rows = {r.message_uid: r.delivered_at for r in db.session.execute(select(OfflineChatMessage)).scalars()}
    assert rows["GeoChat.X.ALPHA.1"] is not None and rows["GeoChat.X.Cyan.2"] is None


# ------------------------------------------------------------------------------- euds cache


def test_euds_cache_follows_tak_connected_clients(feed_app, tak, fake_tak):
    listed = {"subs": _subscriptions()}
    fake_tak.route("GET", "/Marti/api/subscriptions/all", lambda r: listed["subs"])
    with Running(feed_app) as running:
        assert running.feed.poll_once()
        with feed_app.app_context():
            status = dict(db.session.execute(select(EUD.uid, EUD.last_status)).all())
            assert status == {u["uid"]: "Connected" for u in ALL}
            # Something else (an old job, a restart) marks alpha Disconnected: TAK still lists it
            db.session.execute(EUD.__table__.update().where(EUD.uid == "ANDROID-alpha").values(last_status="Disconnected"))
            db.session.commit()
        running.broker.published.clear()
        # bravo leaves TAK
        listed["subs"] = envelope([s for s in _subscriptions()["data"] if s["clientUid"] != "ANDROID-bravo"])
        assert running.feed.poll_once()
        with feed_app.app_context():
            status = dict(db.session.execute(select(EUD.uid, EUD.last_status)).all())
            user_ids = set(db.session.execute(select(EUD.user_id)).scalars())
        assert status == {"ANDROID-alpha": "Connected", "ANDROID-bravo": "Disconnected", "ANDROID-charlie": "Connected"}
        # The feed never links devices to users (TAK owns that)
        assert user_ids == {None}
        announced = [json.loads(b)["data"]["uid"] for e, _rk, b, _h in running.broker.published if e == "flask-socketio"]
        assert sorted(announced) == ["ANDROID-alpha", "ANDROID-bravo"]
        assert "ANDROID-bravo" not in running.feed.clients


def test_feed_own_subscription_is_not_a_device(feed_app, tak, fake_tak):
    subs = _subscriptions()
    subs["data"].append({"clientUid": "raven-node-ping", "callsign": None, "groups": [{"name": "Red", "direction": "OUT"}]})
    fake_tak.route("GET", "/Marti/api/subscriptions/all", lambda r: subs)
    with Running(feed_app) as running:
        assert running.feed.poll_once()
        assert "raven-node-ping" not in running.feed.clients
    assert feed_module.own_uids("raven-node") == {"raven-node", "raven-node-ping"}
    with feed_app.app_context():
        assert db.session.execute(select(EUD).where(EUD.uid == "raven-node-ping")).first() is None


def test_stale_status_job_leaves_tak_mode_alone(feed_app, monkeypatch):
    from raven.blueprints import scheduled_jobs

    @contextlib.contextmanager
    def job_context():
        with feed_app.app_context():
            yield feed_app

    monkeypatch.setattr(scheduled_jobs, "_job_context", job_context)
    with feed_app.app_context():
        db.session.add(EUD(uid="ANDROID-quiet", callsign="QUIET", last_status="Connected"))
        db.session.commit()
    # Would run PostgreSQL-only SQL if it didn't return first
    scheduled_jobs.reconcile_eud_status()
    with feed_app.app_context():
        assert db.session.execute(select(EUD.last_status).where(EUD.uid == "ANDROID-quiet")).scalar() == "Connected"


# ------------------------------------------------------------------------------ eud_handler off


@pytest.mark.parametrize("argv", [["eud_handler"], ["eud_handler", "--ssl"], ["eud_handler", "--udp"]])
def test_eud_handler_opens_no_port_in_tak_mode(monkeypatch, argv):
    from raven.eud_handler import eud_handler

    idled = []

    def forbidden(*args, **kwargs):
        raise AssertionError("eud_handler started a listener in TAK mode")

    monkeypatch.setattr(eud_handler.sys, "argv", argv)
    monkeypatch.setitem(eud_handler.app.config, "RAVEN_TAK_SERVER_MODE", True)
    monkeypatch.setattr(eud_handler, "_idle", idled.append)
    for name in ("EudServer", "EudServerSSL", "EudServerUdp"):
        monkeypatch.setattr(eud_handler, name, forbidden)
    eud_handler.main()
    assert idled == [{"eud_handler": "tcp", "--ssl": "ssl", "--udp": "udp"}[argv[-1]]]


# ------------------------------------------------------------------------- RabbitMQ / shutdown


class _FakeAmqp:
    """pika.BlockingConnection stand-in: the first connect fails, later ones record everything."""

    def __init__(self):
        self.attempts = 0
        self.calls = []
        self.published = []
        self.deliveries = []
        self.consumer = None

    def connection(self, params):
        self.attempts += 1
        if self.attempts == 1:
            raise pika.exceptions.AMQPConnectionError("refused")
        fake = self

        class Channel:
            def exchange_declare(self, exchange, exchange_type, durable):
                fake.calls.append(("exchange", exchange, exchange_type, durable))

            def queue_declare(self, queue, arguments=None):
                fake.calls.append(("queue", queue, arguments))

            def queue_bind(self, queue, exchange, routing_key):
                fake.calls.append(("bind", queue, exchange, routing_key))

            def basic_consume(self, queue, on_message_callback, auto_ack):
                fake.consumer = on_message_callback

            def basic_publish(self, exchange, routing_key, body, properties=None):
                fake.published.append((exchange, routing_key, body, properties.headers))

        class Connection:
            is_open = True

            def channel(self):
                return Channel()

            def process_data_events(self, time_limit=0):
                # pika blocks up to time_limit; a fake that returns at once would spin
                time.sleep(min(time_limit, 0.02))
                while fake.deliveries:
                    exchange, key, body = fake.deliveries.pop(0)
                    fake.consumer(None, types.SimpleNamespace(exchange=exchange, routing_key=key), None, body)

            def close(self):
                self.is_open = False

        return Connection()


def test_rabbit_broker_reconnects_binds_publishes_and_stops(feed_app, monkeypatch):
    amqp = _FakeAmqp()
    monkeypatch.setattr(pika, "BlockingConnection", amqp.connection)
    received = []
    broker = feed_module.RabbitBroker(feed_app, lambda *args: received.append(args))
    broker.bind_dm("ANDROID-a")
    broker.start()
    try:
        assert wait_for(broker.connected.is_set, timeout=5) and amqp.attempts == 2
        broker.bind_dm("BRAVO")
        broker.bind_dm("BRAVO")
        broker.publish("cot_parser", "cot_parser", '{"uid": "u"}', {"raven_source": "tak"})
        amqp.deliveries.append(("groups", "Red.OUT", b'{"uid": "raven-node", "cot": "<event/>"}'))
        assert wait_for(lambda: amqp.published and received)
        assert wait_for(lambda: ("bind", "tak_feed", "dms", "BRAVO") in amqp.calls)
    finally:
        broker.stop()
        broker.join(5)
    assert not broker.is_alive()
    assert ("queue", "tak_feed", feed_module.FEED_QUEUE_ARGUMENTS) in amqp.calls
    assert ("bind", "tak_feed", "groups", "#.OUT") in amqp.calls
    assert ("bind", "tak_feed", "dms", "ANDROID-a") in amqp.calls
    assert ("bind", "cot_parser", "cot_parser", "cot_parser") in amqp.calls
    assert [c for c in amqp.calls if c == ("bind", "tak_feed", "dms", "BRAVO")] == [("bind", "tak_feed", "dms", "BRAVO")]
    assert amqp.published == [("cot_parser", "cot_parser", '{"uid": "u"}', {"raven_source": "tak"})]
    assert received == [("groups", "Red.OUT", b'{"uid": "raven-node", "cot": "<event/>"}')]


def test_stop_closes_the_link_and_reports_stopped(feed_app, tak):
    running = Running(feed_app)
    with running:
        assert wait_for(lambda: read_status(feed_app)["connected"] is True)
    assert not running.thread.is_alive()
    assert not running.feed.connected
    status = read_status(feed_app)
    assert status["connected"] is False and status["error"] == "stopped"
    # Nothing is sent once stopped
    assert running.feed.send_raw("<event/>") is False
