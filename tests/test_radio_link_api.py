"""via_radio in GET /api/eud (the real app): computed per device, and the radio network's address
never reaches a read-only admin."""

from raven.extensions import db
from raven.models.EUD import EUD
from tests.test_admin_viewer_app import _login, _users


def _seed(app):
    with app.app_context():
        db.session.add_all(
            [
                EUD(uid="ANDROID-phone", callsign="PHONE", connection_transport="tls"),
                EUD(uid="RADIO-tcp", callsign="TCP", connection_transport="tcp"),
                EUD(uid="ANDROID-relayed", callsign="RELAYED", relayed_by="GW1", connection_transport="tls"),
                EUD(uid="ANDROID-manet", callsign="MANET", connection_transport="tls", radio_network="10.20.0.0/16"),
                EUD(uid="!a1b2c3d4", callsign="MESH", platform="Meshtastic"),
            ]
        )
        db.session.commit()


def _via_by_uid(client):
    r = client.get("/api/eud?per_page=50", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    return {e["uid"]: e["via_radio"] for e in r.json["results"]}, r.get_data(as_text=True)


def test_api_reports_via_radio_per_device(app):
    _users(app, ["users"])
    _seed(app)
    admin, _ = _login(app, "root", "RootPass1!")
    via, _body = _via_by_uid(admin)
    assert via["ANDROID-phone"] is None
    assert via["RADIO-tcp"] == {"reason": "port", "detail": "8088", "transport": "tcp"}
    assert via["ANDROID-relayed"] == {"reason": "relay", "detail": "GW1"}
    assert via["ANDROID-manet"] == {"reason": "network", "detail": "10.20.0.0/16"}
    assert via["!a1b2c3d4"] == {"reason": "meshtastic", "detail": None}


def test_viewer_never_sees_the_radio_network(app):
    _users(app, ["users"])
    _seed(app)
    viewer, _ = _login(app, "viewer", "ViewPass1!")
    via, body = _via_by_uid(viewer)
    assert via["ANDROID-manet"] == {"reason": "network", "detail": None}
    assert "10.20." not in body


def test_viewer_cannot_sort_devices_by_radio_network(app):
    _users(app, ["users"])
    _seed(app)
    viewer, _ = _login(app, "viewer", "ViewPass1!")
    assert viewer.get("/api/eud?sort_by=radio_network", json={}).status_code == 403
    admin, _ = _login(app, "root", "RootPass1!")
    assert admin.get("/api/eud?sort_by=radio_network", json={}).status_code == 200
