"""Stored federated data follows Users routing (raven/federation_visibility.py): what partner P
sent is listed only to users routed to P (members of its route group) and to web
administrators; a partner that can't be worked out is hidden from everyone else; local rows
are unaffected; Socket.IO pushes federated items to the admin room only."""

import datetime
import importlib
import time

import pytest

from raven import federation_visibility as fv
from raven.extensions import db
from raven.fedhub_routing import route_token
from raven.models.CoT import CoT
from raven.models.EUD import EUD
from raven.models.Group import Group
from raven.models.GroupUser import GroupUser
from raven.models.Marker import Marker
from raven.models.Point import Point
from raven.models.VideoStream import VideoStream

marti_mod = importlib.import_module("raven.blueprints.marti_api.marti_api")
video_marti = importlib.import_module("raven.blueprints.marti_api.video_marti_api")

PARTNER = "partner-p"
OTHER = "partner-q"
P_FULL = "pppp-AAAA"
Q_FULL = "qqqq-BBBB"
UNKNOWN_FULL = "zzzz-CCCC"
SNAPSHOT = (None, {P_FULL: PARTNER, Q_FULL: OTHER})


class _FakeCert:
    def __init__(self, cn):
        self._cn = cn

    def get_subject(self):
        cn = self._cn
        return type("Subject", (), {"commonName": cn, "get_components": lambda self: [(b"CN", cn.encode())]})()


@pytest.fixture(autouse=True)
def hub(monkeypatch):
    fv.reset()
    monkeypatch.setattr(fv, "_hub_snapshot", lambda: SNAPSHOT)
    yield
    fv.reset()


def _group(name):
    group = Group()
    group.name = name
    group.type = "SYSTEM"
    db.session.add(group)
    db.session.flush()
    return group


@pytest.fixture
def world(app):
    """Users: admin, viewer (admin_viewer), routed (in P's route group), unrouted. Devices:
    fed-p (from P), fed-q (from Q), fed-x (unresolvable partner), local. Each device has a
    point, a CoT and a marker; fed-p and local have video feeds; the Federation Hub account has
    a feed with no CoT at all."""
    from flask_security import hash_password

    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    with app.app_context():
        ds = app.security.datastore
        ds.find_or_create_role("administrator")
        ds.find_or_create_role("admin_viewer")
        ds.create_user(username="admin", password=hash_password("x"), roles=["administrator"])
        ds.create_user(username="viewer", password=hash_password("x"), roles=["admin_viewer"])
        ds.create_user(username="routed", password=hash_password("x"))
        ds.create_user(username="unrouted", password=hash_password("x"))
        ds.create_user(username=app.config["RAVEN_FEDHUB_FEDERATE_USERNAME"], password=hash_password("x"))
        db.session.flush()
        route = _group(route_token(PARTNER))
        _group(route_token(OTHER))
        db.session.add(
            GroupUser(user_id=ds.find_user(username="routed").id, group_id=route.id, direction="OUT", enabled=True)
        )
        for uid, provenance in (("fed-p", P_FULL), ("fed-q", Q_FULL), ("fed-x", UNKNOWN_FULL), ("local", None)):
            db.session.add(
                EUD(uid=uid, callsign=uid.upper(), federated_from=provenance, last_status="Connected",
                    last_event_time=now)
            )
        db.session.flush()
        for n, uid in enumerate(("fed-p", "fed-q", "fed-x", "local")):
            cot = CoT(how="m-g", type="a-f-G", uid=f"item-{uid}", sender_uid=uid, timestamp=now, start=now,
                      stale=now + datetime.timedelta(hours=1), xml=f"<event uid='item-{uid}'/>")
            db.session.add(cot)
            db.session.flush()
            point = Point(uid=f"item-{uid}", device_uid=uid, cot_id=cot.id, latitude=1 + n, longitude=1,
                          ce=0, hae=0, le=0, timestamp=now)
            db.session.add(point)
            db.session.flush()
            db.session.add(Marker(uid=f"item-{uid}", point_id=point.id, cot_id=cot.id, callsign=uid))
            if uid in ("fed-p", "local"):
                db.session.add(VideoStream(path=f"cam-{uid}", uid=f"cam-{uid}", cot_id=cot.id,
                                           username=app.config["RAVEN_FEDHUB_FEDERATE_USERNAME"]
                                           if uid == "fed-p" else None,
                                           xml=f"<feed><uid>cam-{uid}</uid><path>cam-{uid}</path></feed>"))
        # A partner feed whose CoT wasn't stored (insert_cot failed): only its account says so
        db.session.add(VideoStream(path="cam-orphan", uid="cam-orphan", cot_id=None,
                                   username=app.config["RAVEN_FEDHUB_FEDERATE_USERNAME"],
                                   xml="<feed><uid>cam-orphan</uid><path>cam-orphan</path></feed>"))
        # A local point with no device (NULL device_uid) must stay listed
        db.session.add(Point(uid="loose", device_uid=None, latitude=5, longitude=5, ce=0, hae=0, le=0,
                             timestamp=now))
        db.session.commit()
    return app


def _web(app, username):
    with app.app_context():
        uniquifier = app.security.datastore.find_user(username=username).fs_uniquifier
    client = app.test_client()
    with client.session_transaction() as session:
        session["_user_id"] = uniquifier
        session["_fresh"] = True
        session["fs_cc"] = "set"
        session["fs_paa"] = time.time()
    return client


def _cert(monkeypatch, cn):
    fake = (lambda: _FakeCert(cn)) if cn else (lambda: False)
    monkeypatch.setattr(marti_mod, "verify_client_cert", fake)
    monkeypatch.setattr(video_marti, "verify_client_cert", fake)


EVERYONE = {"fed-p", "fed-q", "fed-x", "local"}
ROUTED = {"fed-p", "local"}
LOCAL = {"local"}


def _eud_uids(client):
    r = client.get("/api/eud?per_page=100")
    assert r.status_code == 200, r.data
    return {e["uid"] for e in r.get_json()["results"]}


@pytest.mark.parametrize("who, expected", [("admin", EVERYONE), ("viewer", EVERYONE), ("routed", ROUTED),
                                           ("unrouted", LOCAL)])
def test_rest_eud_list(world, who, expected):
    client = _web(world, who)
    assert _eud_uids(client) == expected
    r = client.get("/api/eud?all=1")
    assert {e["uid"] for e in r.get_json()} == expected


def test_paginated_total_counts_only_visible_rows(world):
    body = _web(world, "unrouted").get("/api/eud?per_page=1").get_json()
    assert body["total"] == 1 and [e["uid"] for e in body["results"]] == ["local"]


@pytest.mark.parametrize("who, expected", [("admin", EVERYONE), ("routed", ROUTED), ("unrouted", LOCAL)])
def test_points_cot_markers_map_state(world, who, expected):
    client = _web(world, who)
    points = client.get("/api/point?per_page=100").get_json()["results"]
    # the device-less local point is always there
    assert {p["uid"] for p in points} == {f"item-{u}" for u in expected} | {"loose"}
    cots = client.get("/api/cot?per_page=100").get_json()["results"]
    assert {c["uid"] for c in cots} == {f"item-{u}" for u in expected}
    markers = client.get("/api/markers?per_page=100").get_json()["results"]
    assert {m["uid"] for m in markers} == {f"item-{u}" for u in expected}
    state = client.get("/api/map_state").get_json()
    assert {e["uid"] for e in state["euds"]} == expected
    # Filters that join EUD themselves
    for uid in EVERYONE:
        found = client.get(f"/api/point?uid={uid}&per_page=100").get_json()["results"]
        assert bool(found) == (uid in expected)
    assert {m["uid"] for m in state["markers"]} == {f"item-{u}" for u in expected}


@pytest.mark.parametrize("who, expected", [("admin", EVERYONE), ("routed", ROUTED), ("unrouted", LOCAL)])
def test_marti_contacts_and_client_endpoints_web(world, who, expected):
    client = _web(world, who)
    assert {c["uid"] for c in client.get("/Marti/api/contacts/all").get_json()} == expected
    data = client.get("/Marti/api/clientEndPoints").get_json()["data"]
    assert {c["uid"] for c in data} == expected


@pytest.mark.parametrize("who, expected", [("admin", ROUTED - {"fed-p"}), ("routed", ROUTED), ("unrouted", LOCAL)])
def test_marti_contacts_by_certificate(world, monkeypatch, who, expected):
    """A device sees what its user is routed to; an admin's device isn't an admin web session."""
    _cert(monkeypatch, who)
    uids = {c["uid"] for c in world.test_client().get("/Marti/api/contacts/all").get_json()}
    assert uids == expected


def test_marti_cot_xml_of_a_hidden_device(world, monkeypatch):
    _cert(monkeypatch, "unrouted")
    client = world.test_client()
    assert client.get("/Marti/api/cot/xml/item-fed-p").status_code == 404
    assert client.get("/Marti/api/cot/xml/item-local").status_code == 200
    assert "item-fed-p" not in client.get("/Marti/api/cot/xml/item-fed-p/all").get_data(as_text=True)
    _cert(monkeypatch, "routed")
    assert client.get("/Marti/api/cot/xml/item-fed-p").status_code == 200


def _vcm_paths(response):
    text = response.get_data(as_text=True)
    return {p for p in ("cam-fed-p", "cam-local", "cam-orphan") if f"<path>{p}</path>" in text}


def test_vcm_without_auth_lists_no_federated_feed(world, monkeypatch):
    _cert(monkeypatch, None)
    assert _vcm_paths(world.test_client().get("/Marti/vcm")) == {"cam-local"}


@pytest.mark.parametrize("who, expected", [("routed", {"cam-fed-p", "cam-local"}), ("unrouted", {"cam-local"}),
                                           ("admin", {"cam-local"})])
def test_vcm_and_api_video_by_certificate(world, monkeypatch, who, expected):
    _cert(monkeypatch, who)
    client = world.test_client()
    assert _vcm_paths(client.get("/Marti/vcm")) == expected
    body = client.get("/Marti/api/video").get_json()
    uids = {feed["uuid"] for conn in body["videoConnections"] for feed in conn["feeds"]}
    assert uids == expected


def test_vcm_web_admin_sees_every_feed(world):
    assert _vcm_paths(_web(world, "admin").get("/Marti/vcm")) == {"cam-fed-p", "cam-local", "cam-orphan"}


@pytest.mark.parametrize("who, expected", [("admin", {"cam-fed-p", "cam-local", "cam-orphan"}),
                                           ("routed", {"cam-fed-p", "cam-local"}), ("unrouted", {"cam-local"})])
def test_rest_video_streams(world, who, expected):
    body = _web(world, who).get("/api/video_streams?per_page=100").get_json()
    assert {s["path"] for s in body["results"]} == expected


def test_partner_unresolvable_when_hub_down_hides_even_routed_users_rows(world, monkeypatch):
    monkeypatch.setattr(fv, "_hub_snapshot", lambda: (None, {}))
    assert _eud_uids(_web(world, "routed")) == LOCAL
    assert _eud_uids(_web(world, "admin")) == EVERYONE


def test_disabled_route_membership_sees_nothing_federated(world):
    with world.app_context():
        db.session.query(GroupUser).update({"enabled": False})
        db.session.commit()
    assert _eud_uids(_web(world, "routed")) == LOCAL


def test_hub_snapshot_fails_closed(app, monkeypatch):
    monkeypatch.undo()
    fv.reset()
    monkeypatch.setattr(fv.fedhub_names, "_enabled", lambda: True)

    def down():
        raise RuntimeError("hub down")

    monkeypatch.setattr(fv.fedhub_names, "_default_request_factory", down)
    assert fv._hub_snapshot() == (None, {})
    assert fv.partner_of(P_FULL) is None


# --- Socket.IO -------------------------------------------------------------------------------


class _FakeSocketIO:
    def __init__(self):
        self.sent = []

    def emit(self, event, data, **kwargs):
        self.sent.append((event, data, kwargs))


def _controller():
    from raven.cot_parser.cot_parser import CoTController

    controller = CoTController.__new__(CoTController)
    controller.socketio = _FakeSocketIO()
    controller.logger = None
    return controller


def test_emit_of_a_federated_event_goes_to_the_admin_room_only():
    controller = _controller()
    controller._emitting_federated = True
    controller._emit("marker", {"uid": "m"})
    assert controller.socketio.sent[-1][2]["to"] == fv.ADMIN_ROOM


def test_emit_of_a_federated_eud_goes_to_the_admin_room_only():
    controller = _controller()
    controller._emit("eud", {"uid": "fed-p", "federated_from": P_FULL})
    controller._emit("casevac", {"uid": "c", "eud": {"federated_from": P_FULL}})
    assert all(sent[2].get("to") == fv.ADMIN_ROOM for sent in controller.socketio.sent)


def test_emit_of_local_items_is_unchanged():
    controller = _controller()
    controller._emitting_federated = False
    controller._emit("point", {"uid": "p", "federated_from": None})
    controller._emit("eud", {"uid": "local"})
    assert all("to" not in sent[2] for sent in controller.socketio.sent)
    assert all(sent[2]["namespace"] == "/socket.io" for sent in controller.socketio.sent)


def test_on_message_sets_the_federated_flag(app, monkeypatch):
    """A federated message dropped for having no route group still resets/sets the flag."""
    import json

    controller = _controller()
    controller.context = app.app_context()
    controller.logger = type("L", (), {"warning": lambda *a: None, "error": lambda *a: None,
                                       "debug": lambda *a: None})()
    monkeypatch.setattr(type(controller), "_node_id", lambda self: None)

    class _Ch:
        def basic_ack(self, **k):
            pass

        def basic_nack(self, **k):
            pass

    body = {"uid": "fed-p", "cot": "<event uid='x' type='a-f-G' how='m-g'/>", "federated_from": P_FULL}
    controller.on_message(_Ch(), type("D", (), {"delivery_tag": 1})(), None, json.dumps(body))
    assert controller._emitting_federated is True
    body = {"disconnected": True, "uid": "local"}
    monkeypatch.setattr(type(controller), "send_disconnect_cot", lambda *a, **k: None)
    controller.on_message(_Ch(), type("D", (), {"delivery_tag": 1})(), None, json.dumps(body))
    assert controller._emitting_federated is False


@pytest.mark.parametrize("who, joins", [("admin", True), ("viewer", True), ("unrouted", False)])
def test_socket_connect_joins_admins_to_the_admin_room(world, monkeypatch, who, joins):
    from flask_login import login_user

    from raven.blueprints import raven_socketio

    joined = []
    monkeypatch.setattr(raven_socketio, "_join", joined.append)
    with world.test_request_context():
        login_user(world.security.datastore.find_user(username=who))
        raven_socketio.connect()
    assert joined == ([fv.ADMIN_ROOM] if joins else [])


def test_emit_kwargs_and_payload_check():
    """Shared by cot_parser and the stale-EUD job (scheduled_jobs.reconcile_eud_status, whose
    query is PostgreSQL-only)."""
    assert fv.emit_kwargs(True) == {"to": fv.ADMIN_ROOM}
    assert fv.emit_kwargs(False) == {}
    assert fv.is_federated_payload({"federated_from": P_FULL})
    assert not fv.is_federated_payload({"federated_from": None})
    assert not fv.is_federated_payload(None)


@pytest.mark.parametrize(
    "agent, full",
    [("Java/17.0.8.1", True), ("TAKX/5.8", True), ("iTAK/2.12", True),
     ("okhttp/4.12.0", False), ("", False)],
)
def test_vcm_full_rtsp_url_for_itak_and_takx(world, monkeypatch, agent, full):
    """TAKX (Java/...) and iTAK ignore <protocol>; they get the whole rtsp:// URL in <address>."""
    from xml.etree.ElementTree import fromstring as parse

    _cert(monkeypatch, None)
    body = world.test_client().get("/Marti/vcm", headers={"User-Agent": agent}).get_data(as_text=True)
    addresses = [f.findtext("address") for f in parse(body).findall("feed")]
    assert addresses
    assert all(a.startswith("rtsp://") for a in addresses) is full
    if full:
        assert all("/cam-local" in a or "cam-" in a for a in addresses)


def test_api_video_gives_takx_rtsp(world, monkeypatch):
    """TAKX's player stalls on HLS, so its FeedV2 url is the plain rtsp:// stream."""
    _cert(monkeypatch, "routed")
    client = world.test_client()
    takx = client.get("/Marti/api/video", headers={"User-Agent": "Java/17.0.8.1"}).get_json()
    atak = client.get("/Marti/api/video", headers={"User-Agent": "okhttp/4.12.0"}).get_json()
    takx_urls = [f["url"] for c in takx["videoConnections"] for f in c["feeds"]]
    atak_urls = [f["url"] for c in atak["videoConnections"] for f in c["feeds"]]
    assert takx_urls and all(u.startswith("rtsp://") and ":8554/" in u for u in takx_urls)
    assert atak_urls and all(u.startswith("https://") and "jwt=" in u for u in atak_urls)
