"""The Network page's API (/api/radio/*, raven/blueprints/raven_api/radio_api.py) and its
probes (raven/radio_probe.py).

RabbitMQ is never reached: publish_control, tak_ping and the RabbitMQ connection are replaced by
recorders, and ICMP is faked except in the one test that pings 127.0.0.1 for real.
"""

import importlib.util
import json
import os
import socket
import time
from datetime import UTC, datetime, timedelta

import gevent
import pytest
import sqlalchemy as sa

from raven import radio_probe
from raven.audit import ADMIN_ACTION_LABELS
from raven.extensions import db
from raven.models.AuditEvent import AuditEvent
from raven.models.EUD import EUD
from raven.models.EUDConnectEvent import EUDConnectEvent
from raven.models.Point import Point
from raven.models.RadioNetwork import RadioNetwork
from tests.test_admin_viewer_app import _login, _users


def _naive(dt):
    return dt.astimezone(UTC).replace(tzinfo=None)


NOW = datetime.now(UTC)


def ago(seconds):
    return _naive(datetime.now(UTC) - timedelta(seconds=seconds))


class Recorder:
    def __init__(self):
        self.published = []
        self.tak = []
        self.icmp = []
        self.tak_reply = {"outcome": "pong", "rtt_ms": 42}
        self.tak_raises = None
        self.publish_raises = None
        self.icmp_ok = True


@pytest.fixture(autouse=True)
def rec(monkeypatch):
    radio_probe.reset()
    from raven.blueprints.raven_api import radio_api

    radio_api._partner_cache.clear()
    r = Recorder()

    def no_rabbit(app):
        raise AssertionError("tests must never reach RabbitMQ")

    def publish(app, routing_key, body, mandatory=True):
        if r.publish_raises and mandatory:
            raise r.publish_raises
        r.published.append((routing_key, body, mandatory))

    def tak_ping(app, connection_uid, target_uid):
        r.tak.append((connection_uid, target_uid))
        if r.tak_raises:
            raise r.tak_raises
        return dict(r.tak_reply)

    def icmp_ping(address, **kwargs):
        r.icmp.append(str(address))
        return {"outcome": "reply", "rtt_ms": 7, "sent": 3, "lost": 0}

    monkeypatch.setattr(radio_probe, "_rabbit_connection", no_rabbit)
    monkeypatch.setattr(radio_probe, "publish_control", publish)
    monkeypatch.setattr(radio_probe, "tak_ping", tak_ping)
    monkeypatch.setattr(radio_probe, "icmp_ping", icmp_ping)
    monkeypatch.setattr(radio_probe, "icmp_available", lambda family=socket.AF_INET: r.icmp_ok)
    yield r
    radio_probe.reset()


@pytest.fixture
def users(app):
    _users(app, ["radio_network"])


@pytest.fixture
def admin(app, users):
    client, token = _login(app, "root", "RootPass1!")
    client.environ_base["HTTP_X_CSRFTOKEN"] = token
    return client


@pytest.fixture
def viewer(app, users):
    client, token = _login(app, "viewer", "ViewPass1!")
    client.environ_base["HTTP_X_CSRFTOKEN"] = token
    return client


def add_network(app, name, cidr, radio_type=None):
    with app.app_context():
        n = RadioNetwork(name=name, cidr=cidr, radio_type=radio_type)
        db.session.add(n)
        db.session.commit()
        return n.id


def add_eud(app, uid, **kw):
    kw.setdefault("callsign", uid.upper())
    kw.setdefault("last_rx_at", ago(5))
    with app.app_context():
        e = EUD(uid=uid, **kw)
        db.session.add(e)
        db.session.commit()
        return e.id


def eud(app, uid):
    with app.app_context():
        e = db.session.execute(sa.select(EUD).where(EUD.uid == uid)).scalar_one()
        db.session.expunge(e)
        return e


def audit_rows(app, category="radio"):
    with app.app_context():
        return [
            (a.action, a.success, a.details, a.actor)
            for a in db.session.query(AuditEvent).filter(AuditEvent.category == category).order_by(AuditEvent.id)
        ]


@pytest.fixture
def mesh(app):
    """A small network: MPU5 mesh 10.20.0.0/16, a narrower 10.20.1.0/24, a gateway relaying
    two radios, a phone on 4G, a plain-port radio outside every range and a lost UDP radio."""
    wide = add_network(app, "MPU5 mesh", "10.20.0.0/16", "mpu5")
    narrow = add_network(app, "Team 1", "10.20.1.0/24")
    add_eud(app, "gw", callsign="GW-ALPHA", connection_transport="tcp", last_ip="10.20.3.11",
            last_status="Connected", connected_since=ago(300), msg_rate_per_min=12.5)
    add_eud(app, "r1", relayed_by="GW-ALPHA", platform="ATAK")
    add_eud(app, "mesh1", relayed_by="gw", platform="Meshtastic", last_rx_at=None, last_event_time=ago(120))
    add_eud(app, "p1", connection_transport="tls", last_ip="10.20.1.5", last_status="Connected")
    add_eud(app, "phone4g", connection_transport="tls", last_ip="203.0.113.9", last_status="Connected")
    add_eud(app, "lone", connection_transport="tcp", last_ip="10.99.4.17", last_status="Connected")
    add_eud(app, "udp1", connection_transport="udp", last_ip="10.20.9.9", last_status="Disconnected",
            last_rx_at=ago(4000))
    add_eud(app, "old", connection_transport="tls", last_ip="10.20.1.6", last_rx_at=ago(90000))
    add_eud(app, "fed", connection_transport="tls", federated_from="other-server", last_ip="10.20.1.7")
    return {"wide": wide, "narrow": narrow}


# --- TAK Server mode, access ------------------------------------------------------------------

ROUTES = [
    ("get", "/api/radio/networks"),
    ("post", "/api/radio/networks"),
    ("put", "/api/radio/networks/1"),
    ("delete", "/api/radio/networks/1"),
    ("post", "/api/radio/networks/preview"),
    ("get", "/api/radio/topology"),
    ("post", "/api/radio/devices/gw/ping"),
    ("post", "/api/radio/networks/1/ping_all"),
    ("get", "/api/radio/jobs/" + "a" * 32),
    ("delete", "/api/radio/jobs/" + "a" * 32),
    ("post", "/api/radio/devices/gw/disconnect"),
]


@pytest.mark.parametrize("method,path", ROUTES)
def test_tak_server_mode_hides_every_route(app, admin, method, path):
    app.config["RAVEN_TAK_SERVER_MODE"] = True
    try:
        r = getattr(admin, method)(path, json={})
        assert r.status_code == 404 and r.json["error"] == "not_available", path
        anonymous = getattr(app.test_client(), method)(path, json={})
        assert anonymous.status_code == 404 and anonymous.json["error"] == "not_available"
    finally:
        app.config["RAVEN_TAK_SERVER_MODE"] = False


@pytest.mark.parametrize("method,path", ROUTES)
def test_anonymous_is_refused(app, method, path):
    r = getattr(app.test_client(), method)(path, json={})
    assert r.status_code in (401, 403), path


@pytest.mark.parametrize("method,path", [r for r in ROUTES if r[0] != "get"])
def test_viewer_gets_403_on_every_write(app, viewer, mesh, rec, method, path):
    r = getattr(viewer, method)(path, json={"name": "x", "cidr": "10.1.0.0/16", "method": "tak"})
    assert r.status_code == 403, path
    assert rec.published == [] and rec.tak == [] and rec.icmp == []


def test_viewer_without_the_area_is_refused(app):
    _users(app, ["users"])
    viewer, _ = _login(app, "viewer", "ViewPass1!")
    assert viewer.get("/api/radio/networks").status_code == 403
    assert viewer.get("/api/radio/topology").status_code == 403


def test_radio_network_is_an_admin_area():
    from raven.admin_view import ADMIN_AREAS

    assert "radio_network" in ADMIN_AREAS


def test_setting_removed():
    from raven.defaultconfig import DefaultConfig

    assert not hasattr(DefaultConfig, "RAVEN_RADIO_NETWORKS")


def test_audit_labels_for_every_write_view():
    for view in ("create_network", "update_network", "delete_network", "ping_device",
                 "ping_all_devices", "cancel_ping_job", "disconnect_device"):
        assert view in ADMIN_ACTION_LABELS


# --- networks -------------------------------------------------------------------------------


def test_list_networks_counts_devices_by_health(app, admin, mesh):
    r = admin.get("/api/radio/networks")
    assert r.status_code == 200
    body = r.json
    assert body["can_edit"] is True
    by_name = {n["name"]: n for n in body["networks"]}
    wide = by_name["MPU5 mesh"]
    assert wide["cidr"] == "10.20.0.0/16" and wide["radio_type"] == "mpu5" and not wide["single_address"]
    # gw live, r1 live (relayed: follows its gateway), mesh1 stale, udp1 lost; "old" > 24 h, "fed" excluded
    assert wide["devices"] == {"total": 4, "live": 2, "stale": 1, "lost": 1}
    assert by_name["Team 1"]["devices"] == {"total": 1, "live": 1, "stale": 0, "lost": 0}


def test_viewer_gets_no_ranges(app, viewer, mesh):
    r = viewer.get("/api/radio/networks")
    assert r.status_code == 200
    assert r.json["can_edit"] is False
    assert all(n["cidr"] is None for n in r.json["networks"])
    assert {n["name"] for n in r.json["networks"]} == {"MPU5 mesh", "Team 1"}
    assert "10.20." not in r.get_data(as_text=True)


def test_create_network(app, admin, rec):
    add_eud(app, "a", connection_transport="tls", last_ip="10.30.1.5", last_status="Connected")
    add_eud(app, "rel", relayed_by="A")
    r = admin.post("/api/radio/networks", json={"name": "  Silvus  ", "cidr": " 10.30.0.0/16 ", "radio_type": "silvus"})
    assert r.status_code == 201, r.json
    net = r.json["network"]
    assert net["name"] == "Silvus" and net["cidr"] == "10.30.0.0/16" and net["radio_type"] == "silvus"
    assert r.json["warnings"] == []
    assert r.json["moved"] == {"devices": 1, "relayed": 1}
    # reclassified in the API process and announced to the handlers
    e = eud(app, "a")
    assert e.radio_network == "10.30.0.0/16" and e.radio_network_id == net["id"]
    assert ("__radio_networks__", {"action": "radio_networks_changed"}, False) in rec.published


def test_bare_address_becomes_a_single_address_network(app, admin):
    r = admin.post("/api/radio/networks", json={"name": "One", "cidr": "10.20.1.5"})
    assert r.status_code == 201
    assert r.json["network"]["cidr"] == "10.20.1.5/32" and r.json["network"]["single_address"] is True
    r = admin.post("/api/radio/networks", json={"name": "Six", "cidr": "fd00::5"})
    assert r.json["network"]["cidr"] == "fd00::5/128"
    r = admin.post("/api/radio/networks", json={"name": "Six net", "cidr": "FD00:0:0:1::/64"})
    assert r.status_code == 201 and r.json["network"]["cidr"] == "fd00:0:0:1::/64"


@pytest.mark.parametrize(
    "body,status,code",
    [
        (None, 400, "invalid_request"),
        ([1, 2], 400, "invalid_request"),
        ({"cidr": "10.0.0.0/16"}, 400, "invalid_name"),
        ({"name": "   ", "cidr": "10.0.0.0/16"}, 400, "invalid_name"),
        ({"name": "x" * 65, "cidr": "10.0.0.0/16"}, 400, "invalid_name"),
        ({"name": "a\nb", "cidr": "10.0.0.0/16"}, 400, "invalid_name"),
        ({"name": 5, "cidr": "10.0.0.0/16"}, 400, "invalid_name"),
        ({"name": "N", "cidr": "10.0.0.0/16", "radio_type": "walkie"}, 400, "invalid_request"),
        ({"name": "N"}, 400, "invalid_cidr"),
        ({"name": "N", "cidr": 10}, 400, "invalid_cidr"),
        ({"name": "N", "cidr": "not an address"}, 400, "invalid_cidr"),
        ({"name": "N", "cidr": "10.0.0.0/33"}, 400, "invalid_cidr"),
        ({"name": "N", "cidr": "10.0.0.0/ 8"}, 400, "invalid_cidr"),
        ({"name": "N", "cidr": "fe80::1%eth0"}, 400, "invalid_cidr"),
        ({"name": "N", "cidr": "::ffff:10.0.0.0/120"}, 400, "invalid_cidr"),
        ({"name": "N", "cidr": "10.0.0.0/7"}, 400, "range_too_large"),
        ({"name": "N", "cidr": "0.0.0.0/0"}, 400, "range_too_large"),
        ({"name": "N", "cidr": "fd00::/31"}, 400, "range_too_large"),
    ],
)
def test_create_validation(app, admin, body, status, code):
    r = admin.post("/api/radio/networks", data=json.dumps(body) if body is not None else "x",
                   content_type="application/json")
    assert r.status_code == status, r.json
    assert r.json["error"] == code and r.json["message"]
    with app.app_context():
        assert db.session.query(RadioNetwork).count() == 0


def test_host_bits_get_a_suggestion(app, admin):
    r = admin.post("/api/radio/networks", json={"name": "N", "cidr": "10.20.4.0/20"})
    assert r.status_code == 400
    assert r.json["error"] == "invalid_cidr" and r.json["suggestion"] == "10.20.0.0/20"


def test_duplicates(app, admin):
    add_network(app, "MPU5 mesh", "10.20.0.0/16")
    r = admin.post("/api/radio/networks", json={"name": "mpu5 MESH", "cidr": "10.21.0.0/16"})
    assert r.status_code == 409 and r.json["error"] == "duplicate_name"
    r = admin.post("/api/radio/networks", json={"name": "Other", "cidr": "10.20.0.0/16"})
    assert r.status_code == 409 and r.json["error"] == "duplicate_range"


def test_warnings(app, admin):
    add_network(app, "MPU5 mesh", "10.20.0.0/16")
    r = admin.post("/api/radio/networks", json={"name": "Team", "cidr": "10.20.1.0/24"})
    assert r.status_code == 201
    [overlap] = r.json["warnings"]
    assert overlap["code"] == "overlap" and overlap["other"]["name"] == "MPU5 mesh"
    assert "this one" in overlap["message"]
    r = admin.post("/api/radio/networks", json={"name": "Huge", "cidr": "11.0.0.0/9"})
    assert {w["code"] for w in r.json["warnings"]} == {"very_large", "public_range"}
    r = admin.post("/api/radio/networks", json={"name": "CGNAT", "cidr": "100.64.0.0/16"})
    assert r.json["warnings"] == []


def test_update_network(app, admin, mesh, rec):
    r = admin.put(f"/api/radio/networks/{mesh['narrow']}", json={"name": "Team 1", "cidr": "10.20.3.0/24"})
    assert r.status_code == 200, r.json
    assert r.json["network"]["cidr"] == "10.20.3.0/24"
    assert r.json["moved"] == {"devices": 1, "relayed": 2}  # gw (10.20.3.11), r1 and mesh1 behind it
    assert eud(app, "gw").radio_network_id == mesh["narrow"]
    assert eud(app, "p1").radio_network_id == mesh["wide"]  # 10.20.1.5 back in the wide range
    # its own name is no duplicate; another's is
    r = admin.put(f"/api/radio/networks/{mesh['narrow']}", json={"name": "mpu5 mesh", "cidr": "10.20.3.0/24"})
    assert r.status_code == 409 and r.json["error"] == "duplicate_name"
    r = admin.put(f"/api/radio/networks/{mesh['narrow']}", json={"name": "T", "cidr": "10.20.0.0/16"})
    assert r.status_code == 409 and r.json["error"] == "duplicate_range"
    r = admin.put("/api/radio/networks/999", json={"name": "T", "cidr": "10.50.0.0/16"})
    assert r.status_code == 404 and r.json["error"] == "not_found"
    r = admin.put(f"/api/radio/networks/{mesh['narrow']}", json={"name": "T", "cidr": "nope"})
    assert r.status_code == 400 and r.json["error"] == "invalid_cidr"


def test_delete_network_moves_devices(app, admin, mesh, rec):
    with app.app_context():
        db.session.execute(sa.update(EUD).where(EUD.uid == "p1").values(radio_network_id=mesh["narrow"],
                                                                         radio_network="10.20.1.0/24"))
        db.session.commit()
    r = admin.delete(f"/api/radio/networks/{mesh['narrow']}")
    assert r.status_code == 200
    assert r.json == {"moved": {"devices": 1, "relayed": 0}}
    e = eud(app, "p1")
    assert e.radio_network_id == mesh["wide"] and e.radio_network == "10.20.0.0/16"
    assert rec.published[-1][0] == "__radio_networks__"
    r = admin.delete(f"/api/radio/networks/{mesh['narrow']}")
    assert r.status_code == 404 and r.json["error"] == "not_found"


def test_narrowest_network_wins(app, admin, mesh):
    devices = {d["uid"]: d for d in admin.get("/api/radio/topology").json["devices"]}
    assert devices["p1"]["network_id"] == mesh["narrow"]
    assert devices["gw"]["network_id"] == mesh["wide"]


def test_preview(app, admin, mesh):
    r = admin.post("/api/radio/networks/preview", json={"cidr": "10.20.3.11"})
    assert r.status_code == 200
    body = r.json
    assert body["cidr"] == "10.20.3.11/32" and body["error"] is None
    assert body["moves_in"] == 1 and body["moves_in_relayed"] == 2
    assert {o["name"]: o["winner"] for o in body["overlaps"]} == {"MPU5 mesh": "this"}
    # editing the wide network: its own old range isn't an overlap
    r = admin.post("/api/radio/networks/preview", json={"cidr": "10.20.0.0/15", "id": mesh["wide"]})
    assert r.json["error"] is None
    assert {o["name"]: o["winner"] for o in r.json["overlaps"]} == {"Team 1": "other"}
    assert r.json["moves_in"] == 1  # gw; p1 stays with the narrower Team 1
    # validation problems come back in "error", still 200
    r = admin.post("/api/radio/networks/preview", json={"cidr": "10.20.4.0/20"})
    assert r.status_code == 200 and r.json["error"]["error"] == "invalid_cidr"
    assert r.json["error"]["suggestion"] == "10.20.0.0/20"
    r = admin.post("/api/radio/networks/preview", json={"cidr": "10.20.0.0/16"})
    assert r.json["error"]["error"] == "duplicate_range"
    r = admin.post("/api/radio/networks/preview", json={"cidr": "1.0.0.0/4"})
    assert r.json["error"]["error"] == "range_too_large"
    # request errors
    assert admin.post("/api/radio/networks/preview", data="x", content_type="application/json").status_code == 400
    r = admin.post("/api/radio/networks/preview", json={"cidr": "10.1.0.0/16", "id": "1"})
    assert r.status_code == 400 and r.json["error"] == "invalid_request"
    r = admin.post("/api/radio/networks/preview", json={"cidr": "10.1.0.0/16", "id": 999})
    assert r.status_code == 404 and r.json["error"] == "not_found"


# --- topology -------------------------------------------------------------------------------


def test_topology(app, admin, mesh):
    with app.app_context():
        db.session.add(Point(uid="gw", device_uid="gw", latitude=-27.4, longitude=153.0, hae=40, battery=49.0,
                             timestamp=ago(10)))
        db.session.add(Point(uid="gw", device_uid="gw", latitude=-27.5, longitude=153.1, hae=41, battery=48.0,
                             timestamp=ago(5)))
        for seconds in (100, 200, 300):
            db.session.add(EUDConnectEvent(eud_uid="gw", at=datetime.now(UTC) - timedelta(seconds=seconds)))
        db.session.add(EUDConnectEvent(eud_uid="gw", at=datetime.now(UTC) - timedelta(seconds=5000)))
        db.session.add(EUDConnectEvent(eud_uid="p1", at=datetime.now(UTC)))
        db.session.commit()
    r = admin.get("/api/radio/topology")
    assert r.status_code == 200
    body = r.json
    assert body["thresholds"] == {"stale_s": 60, "lost_s": 600}
    assert body["server"] == {"tls_port": 8089, "tcp_port": 8088}
    assert body["icmp_available"] is True and body["truncated"] is False
    devices = {d["uid"]: d for d in body["devices"]}
    assert set(devices) == {"gw", "r1", "mesh1", "p1", "phone4g", "lone", "udp1"}
    gw = devices["gw"]
    assert gw["kind"] == "gateway" and gw["cluster"] == str(mesh["wide"]) and gw["transport"] == "tcp"
    assert sorted(gw["relays"]) == ["mesh1", "r1"] and gw["relayed_by"] is None
    assert gw["ip"] == "10.20.3.11" and gw["msg_rate_per_min"] == 12.5
    assert gw["reconnects_1h"] == 2 and devices["p1"]["reconnects_1h"] == 0
    assert gw["battery"] == 48 and gw["position"]["lat"] == -27.5 and gw["position"]["hae"] == 41
    assert gw["connected_since"] and gw["last_heard"].endswith("Z")
    assert gw["can"] == {"tak_ping": True, "icmp_ping": True, "disconnect": True}
    r1 = devices["r1"]
    assert r1["kind"] == "relayed" and r1["relayed_by"] == "gw" and r1["cluster"] == str(mesh["wide"])
    assert r1["can"] == {"tak_ping": True, "icmp_ping": False, "disconnect": True}
    mesh1 = devices["mesh1"]
    assert mesh1["kind"] == "relayed" and mesh1["can"]["tak_ping"] is False
    assert devices["p1"]["kind"] == "phone" and devices["p1"]["cluster"] == str(mesh["narrow"])
    assert devices["phone4g"]["cluster"] == "internet" and devices["phone4g"]["network_id"] is None
    assert devices["lone"]["kind"] == "radio" and devices["lone"]["cluster"] == "unmatched"
    udp1 = devices["udp1"]
    assert udp1["kind"] == "radio" and udp1["connected_since"] is None
    assert udp1["can"] == {"tak_ping": False, "icmp_ping": True, "disconnect": False}
    assert body["summary"] == {
        "online_by_kind": {"radio": 1, "gateway": 1, "relayed": 2, "phone": 2},
        "stale": 1, "lost": 1, "networks": 2,
    }
    # newest first
    heard = [d["last_heard"] for d in body["devices"]]
    assert heard == sorted(heard, reverse=True)


def test_topology_for_viewer_is_redacted(app, viewer, mesh):
    r = viewer.get("/api/radio/topology")
    assert r.status_code == 200
    for d in r.json["devices"]:
        assert d["ip"] is None
        assert d["can"] == {"tak_ping": False, "icmp_ping": False, "disconnect": False}
        assert d["partners"] == []
    text = r.get_data(as_text=True)
    assert "10.20." not in text and "203.0.113" not in text and "hidden" not in text


def test_topology_truncates_at_1000(app, admin, monkeypatch):
    from raven.blueprints.raven_api import radio_api

    monkeypatch.setattr(radio_api, "MAX_DEVICES", 3)
    for i in range(5):
        add_eud(app, f"d{i}", connection_transport="tls", last_rx_at=ago(10 + i))
    body = admin.get("/api/radio/topology").json
    assert body["truncated"] is True
    assert [d["uid"] for d in body["devices"]] == ["d0", "d1", "d2"]


def test_topology_partners(app, admin, viewer, monkeypatch):
    from raven import fedhub_routing
    from raven.blueprints.raven_api import radio_api

    with app.app_context():
        user_id = app.security.datastore.find_user(username="root").id
    add_eud(app, "routed", connection_transport="tcp", user_id=user_id)
    monkeypatch.setattr(fedhub_routing, "routes_by_user", lambda: {user_id: ["ca-1", "ca-2"]})
    monkeypatch.setattr(radio_api, "_partner_names", lambda: {"ca-1": "County TAK"})
    devices = {d["uid"]: d for d in admin.get("/api/radio/topology").json["devices"]}
    assert devices["routed"]["partners"] == [{"id": "ca-1", "name": "County TAK"}, {"id": "ca-2", "name": "ca-2"}]
    # viewers only with the federation_hub area (this one has radio_network only)
    devices = {d["uid"]: d for d in viewer.get("/api/radio/topology").json["devices"]}
    assert devices["routed"]["partners"] == []


def test_topology_icmp_unavailable(app, admin, mesh, rec):
    rec.icmp_ok = False
    body = admin.get("/api/radio/topology").json
    assert body["icmp_available"] is False
    assert not any(d["can"]["icmp_ping"] for d in body["devices"])


# --- ping -----------------------------------------------------------------------------------


def test_tak_ping_own_connection(app, admin, mesh, rec):
    r = admin.post("/api/radio/devices/gw/ping", json={"method": "tak"})
    assert r.status_code == 200, r.json
    assert r.json["method"] == "tak" and r.json["outcome"] == "pong" and r.json["ok"] is True
    assert r.json["rtt_ms"] == 42 and r.json["sent"] == 1 and r.json["lost"] == 0
    assert r.json["measured_via"] is None and r.json["target_ip"] is None
    assert rec.tak == [("gw", "gw")]
    [(action, ok, details, actor)] = audit_rows(app)
    assert action == "radio_ping" and ok and "method=tak" in details and actor == "root"


def test_tak_ping_relayed_goes_through_gateway(app, admin, mesh, rec):
    rec.tak_reply = {"outcome": "traffic", "rtt_ms": None}
    r = admin.post("/api/radio/devices/r1/ping", json={"method": "tak"})
    assert r.status_code == 200
    assert r.json["outcome"] == "traffic" and r.json["ok"] is False and r.json["measured_via"] == "GW-ALPHA"
    assert rec.tak == [("gw", "r1")]


def test_tak_ping_errors(app, admin, mesh, rec):
    def post(uid, body):
        return admin.post(f"/api/radio/devices/{uid}/ping", json=body)

    assert post("gw", {}).json["error"] == "invalid_request"
    assert post("gw", {"method": "http"}).status_code == 400
    r = post("nobody", {"method": "tak"})
    assert r.status_code == 404 and r.json["error"] == "not_found"
    r = post("fed", {"method": "tak"})
    assert r.status_code == 404  # federated devices aren't ours to ping
    r = post("mesh1", {"method": "tak"})
    assert r.status_code == 400 and r.json["error"] == "invalid_request"
    r = post("udp1", {"method": "tak"})
    assert r.status_code == 409 and r.json["error"] == "offline"
    with app.app_context():
        db.session.execute(sa.update(EUD).where(EUD.uid == "udp1").values(last_status="Connected"))
        db.session.commit()
    r = post("udp1", {"method": "tak"})
    assert r.status_code == 400 and r.json["error"] == "invalid_request"
    rec.tak_raises = radio_probe.Offline()
    r = post("gw", {"method": "tak"})
    assert r.status_code == 409 and r.json["error"] == "offline"
    rec.tak_raises = radio_probe.BrokerUnavailable("down")
    r = post("p1", {"method": "tak"})
    assert r.status_code == 503 and r.json["error"] == "service_unavailable"
    assert [row[1] for row in audit_rows(app)] == [False, False]


@pytest.mark.parametrize("uid", ["a" * 256, "a%20b", "a%09b", "%00x", "..%5C..", "x%7F"])
def test_uid_path_is_validated(app, admin, uid):
    for path in (f"/api/radio/devices/{uid}/ping", f"/api/radio/devices/{uid}/disconnect"):
        r = admin.post(path, json={"method": "tak"})
        assert r.status_code in (400, 404), (path, r.status_code)
        if r.status_code == 400:
            assert r.json["error"] == "invalid_request"


def test_icmp_targets_only_the_stored_address(app, admin, mesh, rec):
    # Nothing in the request can choose the address: extra fields are ignored
    r = admin.post(
        "/api/radio/devices/gw/ping",
        json={"method": "icmp", "ip": "8.8.8.8", "target": "8.8.8.8", "target_ip": "8.8.8.8", "address": "1.1.1.1"},
        query_string={"ip": "8.8.8.8"},
    )
    assert r.status_code == 200, r.json
    assert rec.icmp == ["10.20.3.11"]
    assert r.json["target_ip"] == "10.20.3.11" and r.json["outcome"] == "reply" and r.json["ok"] is True
    assert r.json["sent"] == 3 and r.json["lost"] == 0 and r.json["rtt_ms"] == 7
    [(action, _ok, details, _)] = audit_rows(app)
    assert action == "radio_ping" and "target=10.20.3.11" in details


def test_icmp_errors(app, admin, mesh, rec):
    r = admin.post("/api/radio/devices/r1/ping", json={"method": "icmp"})
    assert r.status_code == 409 and r.json["error"] == "no_ip"
    add_eud(app, "bcast", connection_transport="tcp", last_ip="255.255.255.255")
    add_eud(app, "mcast", connection_transport="tcp", last_ip="224.0.0.1")
    add_eud(app, "junk", connection_transport="tcp", last_ip="not-an-ip")
    for uid in ("bcast", "mcast", "junk"):
        assert admin.post(f"/api/radio/devices/{uid}/ping", json={"method": "icmp"}).json["error"] == "no_ip"
    rec.icmp_ok = False
    r = admin.post("/api/radio/devices/gw/ping", json={"method": "icmp"})
    assert r.status_code == 503 and r.json["error"] == "icmp_unavailable"
    assert rec.icmp == []


def test_icmp_socket_failing_mid_request_is_503(app, admin, mesh, monkeypatch):
    def broken(address, **kwargs):
        raise radio_probe.IcmpUnavailable("Operation not permitted")

    monkeypatch.setattr(radio_probe, "icmp_ping", broken)
    r = admin.post("/api/radio/devices/gw/ping", json={"method": "icmp"})
    assert r.status_code == 503 and r.json["error"] == "icmp_unavailable"


def test_icmp_available_is_false_when_the_socket_cant_open(monkeypatch):
    monkeypatch.undo()  # the real icmp_available
    radio_probe.reset()

    def refuse(*args, **kwargs):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(radio_probe.socket, "socket", refuse)
    assert radio_probe.icmp_available() is False
    with pytest.raises(radio_probe.IcmpUnavailable):
        radio_probe.icmp_ping(radio_probe.icmp_target("127.0.0.1"))
    radio_probe.reset()


def test_viewer_cannot_ping_or_disconnect(app, viewer, mesh, rec):
    for path in ("/api/radio/devices/gw/ping", "/api/radio/devices/gw/disconnect"):
        assert viewer.post(path, json={"method": "icmp"}).status_code == 403
    assert rec.icmp == [] and rec.tak == [] and rec.published == []


def test_rate_limit_per_device(app, admin, mesh, rec):
    assert admin.post("/api/radio/devices/gw/ping", json={"method": "tak"}).status_code == 200
    r = admin.post("/api/radio/devices/gw/ping", json={"method": "icmp"})
    assert r.status_code == 429 and r.json["error"] == "rate_limited"
    assert 1 <= r.json["retry_after_s"] <= 15
    # another device is fine
    assert admin.post("/api/radio/devices/p1/ping", json={"method": "tak"}).status_code == 200


def test_ping_is_for_radios_only(app, admin, mesh, rec):
    # Internet / cellular devices talk to the server when live; their address is a router.
    dev = {d["uid"]: d for d in admin.get("/api/radio/topology").json["devices"]}
    assert dev["phone4g"]["can"]["tak_ping"] is False and dev["phone4g"]["can"]["icmp_ping"] is False
    assert dev["gw"]["can"]["icmp_ping"] is True
    for method in ("tak", "icmp"):
        r = admin.post("/api/radio/devices/phone4g/ping", json={"method": method})
        assert r.status_code == 409 and r.json["error"] == "not_a_radio"
    assert rec.tak == [] and rec.icmp == []


def test_rate_limit_global(app, admin, rec):
    for i in range(11):
        add_eud(app, f"g{i}", connection_transport="tcp", last_status="Connected")  # radios: only they ping
    for i in range(10):
        assert admin.post(f"/api/radio/devices/g{i}/ping", json={"method": "tak"}).status_code == 200
    r = admin.post("/api/radio/devices/g10/ping", json={"method": "tak"})
    assert r.status_code == 429 and 1 <= r.json["retry_after_s"] <= 10
    assert len(rec.tak) == 10


def test_rate_limiter_windows():
    limiter = radio_probe.RateLimiter(device_interval=15, global_limit=2, global_window=10)
    assert limiter.reserve("a", now=100) is None
    assert limiter.reserve("a", now=105) == 10
    assert limiter.reserve("b", now=106) is None
    assert limiter.reserve("c", now=107) == 3  # global: the first slot frees at 110
    assert limiter.reserve("c", now=110) is None
    assert limiter.reserve("a", now=115.5) == 1  # its own 15 s are up, but 106 and 110 fill the window
    assert limiter.reserve("a", now=116.5) is None


# --- disconnect -----------------------------------------------------------------------------


def test_disconnect(app, admin, mesh, rec):
    r = admin.post("/api/radio/devices/p1/disconnect", json={})
    assert r.status_code == 200 and r.json == {"dropped": ["p1"]}
    assert rec.published == [("p1", {"action": "disconnect", "uid": "p1"}, True)]
    [(action, ok, _details, actor)] = audit_rows(app)
    assert action == "radio_disconnect" and ok and actor == "root"


def test_disconnect_gateway_drops_its_relays(app, admin, mesh, rec):
    r = admin.post("/api/radio/devices/r1/disconnect", json={})
    assert r.status_code == 200
    assert r.json["dropped"][0] == "gw" and sorted(r.json["dropped"][1:]) == ["mesh1", "r1"]
    assert rec.published == [("gw", {"action": "disconnect", "uid": "gw"}, True)]


def test_disconnect_errors(app, admin, mesh, rec):
    r = admin.post("/api/radio/devices/udp1/disconnect", json={})
    assert r.status_code == 409 and r.json["error"] == "offline"
    assert admin.post("/api/radio/devices/nobody/disconnect", json={}).status_code == 404
    assert admin.post("/api/radio/devices/fed/disconnect", json={}).status_code == 404
    rec.publish_raises = radio_probe.Offline()
    r = admin.post("/api/radio/devices/gw/disconnect", json={})
    assert r.status_code == 409 and r.json["error"] == "offline"
    rec.publish_raises = radio_probe.BrokerUnavailable("down")
    r = admin.post("/api/radio/devices/gw/disconnect", json={})
    assert r.status_code == 503 and r.json["error"] == "service_unavailable"
    assert [row[1] for row in audit_rows(app)] == [False, False]


# --- ping all -------------------------------------------------------------------------------


@pytest.fixture
def fast_jobs(monkeypatch):
    monkeypatch.setattr(radio_probe, "JOB_GAP_S", 0.01)


def test_ping_all(app, admin, mesh, rec, fast_jobs):
    r = admin.post(f"/api/radio/networks/{mesh['wide']}/ping_all", json={"method": "tak"})
    assert r.status_code == 202
    job_id = r.json["job_id"]
    radio_probe.get_job(job_id).greenlet.join(5)
    body = admin.get(f"/api/radio/jobs/{job_id}").json
    assert body["finished"] is True and body["cancelled"] is False
    assert body["network_id"] == mesh["wide"]
    # gw and r1 pinged (r1 through gw); mesh1 (Meshtastic) and udp1 (offline UDP) skipped
    assert body["total"] == 2 and body["done"] == 2 and body["skipped"] == 2
    assert sorted(rec.tak) == [("gw", "gw"), ("gw", "r1")]
    assert {res["uid"]: res["measured_via"] for res in body["results"]} == {"gw": None, "r1": "GW-ALPHA"}
    assert all(res["outcome"] == "pong" and res["ok"] for res in body["results"])
    assert body["current"] is None
    rows = audit_rows(app)
    assert [row[0] for row in rows] == ["radio_ping", "radio_ping"] and all("ping all" not in r[2] for r in rows)
    assert all(row[3] == "root" for row in rows)


def test_ping_all_busy_cancel_and_errors(app, admin, mesh, rec, monkeypatch):
    monkeypatch.setattr(radio_probe, "JOB_GAP_S", 30)
    r = admin.post(f"/api/radio/networks/{mesh['wide']}/ping_all", json={"method": "tak"})
    job_id = r.json["job_id"]
    gevent.sleep(0.05)
    r = admin.post(f"/api/radio/networks/{mesh['wide']}/ping_all", json={"method": "tak"})
    assert r.status_code == 409 and r.json["error"] == "busy" and r.json["job_id"] == job_id
    r = admin.delete(f"/api/radio/jobs/{job_id}")
    assert r.status_code == 200 and r.json["job_id"] == job_id
    radio_probe.get_job(job_id).greenlet.join(5)
    body = admin.get(f"/api/radio/jobs/{job_id}").json
    assert body["finished"] and body["cancelled"] and body["done"] == 1
    # a new job may start once the old one finished
    r = admin.post(f"/api/radio/networks/{mesh['wide']}/ping_all", json={"method": "tak"})
    assert r.status_code == 202
    admin.delete(f"/api/radio/jobs/{r.json['job_id']}")

    r = admin.post(f"/api/radio/networks/{mesh['wide']}/ping_all", json={"method": "icmp"})
    assert r.status_code == 400 and r.json["error"] == "invalid_request"
    r = admin.post("/api/radio/networks/999/ping_all", json={"method": "tak"})
    assert r.status_code == 404 and r.json["error"] == "not_found"
    assert admin.get("/api/radio/jobs/not-a-job").json["error"] == "invalid_request"
    r = admin.get("/api/radio/jobs/" + "b" * 32)
    assert r.status_code == 404 and r.json["error"] == "not_found"
    assert admin.delete("/api/radio/jobs/" + "b" * 32).status_code == 404


def test_ping_all_waits_for_the_global_limit(app, admin, mesh, rec, fast_jobs):
    for i in range(10):
        assert radio_probe.limiter.reserve(f"other{i}") is None
    job_id = admin.post(f"/api/radio/networks/{mesh['wide']}/ping_all", json={"method": "tak"}).json["job_id"]
    gevent.sleep(0.3)
    job = radio_probe.get_job(job_id)
    assert job.done == 0 and not job.finished and rec.tak == []
    radio_probe.cancel_job(job_id)
    job.greenlet.join(5)
    assert job.finished and job.cancelled and rec.tak == []


def test_job_results_redacted_for_viewer(app, admin, viewer, mesh):
    job = radio_probe.Job(mesh["wide"], [], 0, "root")
    job.results.append({"uid": "gw", "target_ip": "10.20.3.11", "outcome": "reply"})
    job.finished, job.finished_at = True, time.monotonic()
    radio_probe._jobs[job.id] = job
    assert admin.get(f"/api/radio/jobs/{job.id}").json["results"][0]["target_ip"] == "10.20.3.11"
    r = viewer.get(f"/api/radio/jobs/{job.id}")
    assert r.status_code == 200 and r.json["results"][0]["target_ip"] is None


def test_finished_jobs_expire_after_10_minutes():
    job = radio_probe.Job(1, [], 0, "root")
    job.finished, job.finished_at = True, time.monotonic() - 601
    radio_probe._jobs[job.id] = job
    assert radio_probe.get_job(job.id) is None


# --- radio_probe internals ------------------------------------------------------------------


def test_real_icmp_ping_does_not_block_gevent(monkeypatch):
    monkeypatch.undo()
    radio_probe.reset()
    if not radio_probe.icmp_available():
        pytest.skip("unprivileged ICMP sockets aren't allowed here")
    ticks = []

    def ticker():
        while True:
            ticks.append(1)
            gevent.sleep(0.02)

    background = gevent.spawn(ticker)
    try:
        result = radio_probe.icmp_ping(radio_probe.icmp_target("127.0.0.1"), count=2, interval=0.2)
        assert result["outcome"] == "reply" and result["sent"] == 2 and result["lost"] == 0
        assert result["rtt_ms"] is not None
        before = len(ticks)
        # an address nobody answers (TEST-NET-1): the wait yields to other greenlets
        started = time.monotonic()
        lost = radio_probe.icmp_ping(radio_probe.icmp_target("192.0.2.1"), count=1, timeout=0.3)
        assert lost == {"outcome": "no_reply", "rtt_ms": None, "sent": 1, "lost": 1}
        if time.monotonic() - started < 0.25:
            pytest.skip("no route to 192.0.2.1 here: the send failed at once, nothing to wait for")
        assert len(ticks) - before >= 5
    finally:
        background.kill()


def test_icmp_target_rules():
    assert str(radio_probe.icmp_target("10.1.2.3")) == "10.1.2.3"
    assert str(radio_probe.icmp_target("::ffff:10.1.2.3")) == "10.1.2.3"
    assert str(radio_probe.icmp_target("fe80::1%eth0")) == "fe80::1"
    for bad in (None, "", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255", "host.example"):
        assert radio_probe.icmp_target(bad) is None


def test_clean_tak_reply():
    clean = radio_probe._clean_tak_reply
    assert clean({"ping_id": "p", "outcome": "pong", "rtt_ms": 12.4}, "p") == {"outcome": "pong", "rtt_ms": 12}
    assert clean({"ping_id": "p", "outcome": "traffic", "rtt_ms": 5}, "p") == {"outcome": "traffic", "rtt_ms": None}
    assert clean({"ping_id": "q", "outcome": "pong", "rtt_ms": 1}, "p") is None
    assert clean({"ping_id": "p", "outcome": "reply", "rtt_ms": 1}, "p") is None
    assert clean({"ping_id": "p", "outcome": "pong", "rtt_ms": -1}, "p") is None
    assert clean({"ping_id": "p", "outcome": "pong", "rtt_ms": True}, "p") is None
    assert clean("x", "p") is None


class FakeChannel:
    def __init__(self, replies=(), unroutable=False):
        self.replies = list(replies)
        self.unroutable = unroutable
        self.sent = []

    def exchange_declare(self, *a, **k):
        pass

    def queue_declare(self, queue, exclusive, auto_delete):
        assert queue == "" and exclusive and auto_delete

        class M:
            class method:
                queue = "amq.gen-reply"

        return M

    def confirm_delivery(self):
        pass

    def basic_publish(self, exchange, routing_key, body, properties, mandatory):
        import pika

        self.sent.append((exchange, routing_key, json.loads(body), mandatory))
        if self.unroutable:
            raise pika.exceptions.UnroutableError([])

    def consume(self, queue, auto_ack, inactivity_timeout):
        assert queue == "amq.gen-reply"
        while True:
            if self.replies:
                reply = self.replies.pop(0)
                yield (object(), None, reply(self.sent[-1][2]["ping_id"]).encode())
            else:
                yield (None, None, None)

    def cancel(self):
        pass


class FakeConnection:
    def __init__(self, channel):
        self._channel = channel
        self.closed = False

    def channel(self):
        return self._channel

    def close(self):
        self.closed = True


def _real_tak_ping(monkeypatch, channel):
    monkeypatch.undo()
    connection = FakeConnection(channel)
    monkeypatch.setattr(radio_probe, "_rabbit_connection", lambda app: connection)
    monkeypatch.setattr(radio_probe, "TAK_PING_REPLY_WAIT_S", 0.5)
    return connection


def test_tak_ping_rpc(monkeypatch):
    channel = FakeChannel(
        replies=[
            lambda pid: json.dumps({"ping_id": "someone-else", "outcome": "pong", "rtt_ms": 1}),
            lambda pid: "not json",
            lambda pid: json.dumps({"ping_id": pid, "outcome": "pong", "rtt_ms": 681, "at": "x"}),
        ]
    )
    connection = _real_tak_ping(monkeypatch, channel)
    assert radio_probe.tak_ping(None, "gw", "r1") == {"outcome": "pong", "rtt_ms": 681}
    [(exchange, key, body, mandatory)] = channel.sent
    assert exchange == "eud_control" and key == "gw" and mandatory is True
    assert body["action"] == "tak_ping" and body["uid"] == "gw" and body["target"] == "r1"
    assert body["reply_to"] == "amq.gen-reply" and len(body["ping_id"]) == 32
    assert connection.closed


def test_tak_ping_rpc_no_reply_and_offline(monkeypatch):
    _real_tak_ping(monkeypatch, FakeChannel())
    assert radio_probe.tak_ping(None, "gw", "gw") == {"outcome": "none", "rtt_ms": None}
    _real_tak_ping(monkeypatch, FakeChannel(unroutable=True))
    with pytest.raises(radio_probe.Offline):
        radio_probe.tak_ping(None, "gw", "gw")


def test_broker_down_is_broker_unavailable(monkeypatch):
    import pika

    monkeypatch.undo()

    def down(app):
        raise pika.exceptions.AMQPConnectionError("refused")

    monkeypatch.setattr(radio_probe, "_rabbit_connection", down)
    with pytest.raises(radio_probe.BrokerUnavailable):
        radio_probe.tak_ping(None, "gw", "gw")
    with pytest.raises(radio_probe.BrokerUnavailable):
        radio_probe.publish_control(None, "gw", {"action": "disconnect", "uid": "gw"})
    radio_probe.announce_networks_changed(None)  # only logged


def test_publish_control_unroutable_is_offline(monkeypatch):
    monkeypatch.undo()
    channel = FakeChannel(unroutable=True)
    monkeypatch.setattr(radio_probe, "_rabbit_connection", lambda app: FakeConnection(channel))
    with pytest.raises(radio_probe.Offline):
        radio_probe.publish_control(None, "gw", {"action": "disconnect", "uid": "gw"})


# --- reclassify, migration ------------------------------------------------------------------


def test_reclassify_leaves_relayed_and_federated_rows(app, mesh):
    from raven.blueprints.raven_api.radio_api import reclassify

    with app.app_context():
        db.session.execute(sa.update(EUD).values(radio_network=None, radio_network_id=None))
        db.session.execute(sa.update(EUD).where(EUD.uid == "r1").values(last_ip="10.20.1.9"))
        db.session.commit()
        reclassify()
        db.session.commit()
    assert eud(app, "p1").radio_network_id == mesh["narrow"]
    assert eud(app, "gw").radio_network == "10.20.0.0/16"
    assert eud(app, "r1").radio_network_id is None
    assert eud(app, "fed").radio_network_id is None
    assert eud(app, "phone4g").radio_network_id is None


def _load(name):
    import raven

    path = os.path.join(os.path.dirname(raven.__file__), "migrations", "versions", f"{name}.py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_migration_is_the_single_head():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    import raven

    config = Config()
    config.set_main_option("script_location", os.path.join(os.path.dirname(raven.__file__), "migrations"))
    script = ScriptDirectory.from_config(config)
    assert len(script.get_heads()) == 1
    assert "e7c1a9d35b42" in {rev.revision for rev in script.walk_revisions()}
    assert _load("e7c1a9d35b42_radio_networks").down_revision == "c3a8f1d6e2b9"


def test_migration_upgrade_and_downgrade(tmp_path):
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    chain = [_load(n) for n in (
        "9c4e1d2b7a31_baseline", "4e932cbe1fb6_packages_tak_prereq_to_string", "b7d3e5a1c2f4_user_source",
        "c5f1a7d93e20_federation_user_routes", "c3a8f1d6e2b9_eud_radio_link", "e7c1a9d35b42_radio_networks",
    )]
    for earlier, later in zip(chain, chain[1:]):
        assert later.down_revision == earlier.revision
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    try:
        with engine.begin() as conn:
            with Operations.context(MigrationContext.configure(conn)):
                for m in chain:
                    m.upgrade()
                # run again over what's there (a box that ran the unreleased build): no-op
                chain[-2].upgrade()
                chain[-1].upgrade()
        inspector = sa.inspect(engine)
        cols = {c["name"]: c for c in inspector.get_columns("radio_networks")}
        assert set(cols) == {"id", "name", "cidr", "radio_type", "created_at", "updated_at"}
        assert not cols["name"]["nullable"] and not cols["cidr"]["nullable"] and cols["radio_type"]["nullable"]
        assert sorted(u["column_names"] for u in inspector.get_unique_constraints("radio_networks")) == [
            ["cidr"], ["name"]]
        events = inspector.get_foreign_keys("eud_connect_events")
        assert events[0]["referred_table"] == "euds" and events[0]["options"].get("ondelete") == "CASCADE"
        assert {"ix_eud_connect_events_eud_uid", "ix_eud_connect_events_at"} <= {
            i["name"] for i in inspector.get_indexes("eud_connect_events")}
        euds = {c["name"] for c in inspector.get_columns("euds")}
        assert {"last_ip", "connected_since", "msg_rate_per_min", "radio_network_id", "radio_network"} <= euds
        fk = [f for f in inspector.get_foreign_keys("euds") if f["constrained_columns"] == ["radio_network_id"]]
        assert fk[0]["referred_table"] == "radio_networks" and fk[0]["options"].get("ondelete") == "SET NULL"
        with engine.begin() as conn:
            with Operations.context(MigrationContext.configure(conn)):
                chain[-1].downgrade()
                chain[-1].downgrade()
        inspector = sa.inspect(engine)
        assert "radio_networks" not in inspector.get_table_names()
        assert "eud_connect_events" not in inspector.get_table_names()
        euds = {c["name"] for c in inspector.get_columns("euds")}
        assert not {"last_ip", "connected_since", "msg_rate_per_min", "radio_network_id"} & euds
        assert "radio_network" in euds
    finally:
        engine.dispose()


def test_preview_is_not_an_admin_action(app):
    from raven.audit import ADMIN_SKIPPED_VIEWS, init_audit

    assert "preview_network" in ADMIN_SKIPPED_VIEWS
    init_audit(app)  # the CLI-mode test app doesn't wire the audit hooks; must precede any request
    _users(app, ["radio_network"])
    admin, token = _login(app, "root", "RootPass1!")
    admin.environ_base["HTTP_X_CSRFTOKEN"] = token
    before = len(audit_rows(app, "admin"))
    assert admin.post("/api/radio/networks/preview", json={"cidr": "10.30.0.0/16"}).status_code == 200
    assert len(audit_rows(app, "admin")) == before
    assert admin.post("/api/radio/networks", json={"name": "N", "cidr": "10.30.0.0/16"}).status_code == 201
    rows = audit_rows(app, "admin")
    assert len(rows) == before + 1 and rows[-1][3] == "root"


def test_save_failure_other_than_a_clash_is_500(app, admin, monkeypatch):
    from raven.blueprints.raven_api import radio_api

    def boom():
        raise RuntimeError("disk full")

    monkeypatch.setattr(radio_api, "reclassify", boom)
    r = admin.post("/api/radio/networks", json={"name": "N", "cidr": "10.30.0.0/16"})
    assert r.status_code == 500 and r.json["error"] == "internal_error"
    with app.app_context():
        assert db.session.query(RadioNetwork).count() == 0


def test_topology_federated_devices(app, admin, viewer, monkeypatch):
    """The Federation layer's list: devices learnt from partners, newest first, named by
    the partner they came from; not for viewers without the federation_hub area."""
    from raven import fedhub_names

    names = {"622713fa-ODmwo4kG": "County TAK"}
    monkeypatch.setattr(fedhub_names, "resolver", lambda: names.get)
    add_eud(app, "local1", connection_transport="tls")
    add_eud(app, "remote1", callsign="RED-1", federated_from="622713fa-ODmwo4kG", last_rx_at=ago(30))
    add_eud(app, "remote2", callsign="RED-2", federated_from="622713fa-ODmwo4kG", last_rx_at=ago(5))
    add_eud(app, "remote3", callsign="BLUE-1", federated_from="unknown-xyz", last_rx_at=ago(700))
    add_eud(app, "remote-old", federated_from="622713fa-ODmwo4kG", last_rx_at=ago(90000))
    body = admin.get("/api/radio/topology").json
    assert "remote1" not in {d["uid"] for d in body["devices"]}
    fed = body["federated"]
    assert [f["uid"] for f in fed] == ["remote2", "remote1", "remote3"]
    assert fed[0] == {
        "uid": "remote2", "callsign": "RED-2", "user": None, "from": "County TAK",
        "from_id": "622713fa", "last_heard": fed[0]["last_heard"], "health": "live",
    }
    assert fed[2]["from"] is None and fed[2]["health"] == "lost"
    assert viewer.get("/api/radio/topology").json["federated"] == []
