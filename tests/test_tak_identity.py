"""TAK Server mode, identity area: users, groups, certificates, connected EUDs, /api/features,
/api/tak/status, web login with TAK credentials and the 409s, against tests/tak_fake.py."""

import base64
import json
from urllib.parse import unquote

import pytest
from flask_security import hash_password

from raven.extensions import db
from raven.models.user import User
from raven.tak.capabilities import ALWAYS, HELPER, _version_cache
from tests.tak_fake import FakeTak, envelope

UM = "/Marti/api/user-management/api"
CONTRACT_CAPABILITIES = {
    "users.create", "users.delete", "users.password", "users.groups", "groups.edit", "certs.create",
    "certs.revoke", "certs.download", "eud.disconnect", "missions.edit", "datapackages.delete",
    "profiles.edit", "video.edit", "federation.view", "policy.view",
}  # fmt: skip
PASSWORD = "Str0ng-Password-123!"


class TakState:
    """A small stateful TAK: file users with IN/OUT groups, certs, subscriptions, passwords."""

    def __init__(self):
        self.users = {
            "alice": {"both": ["Blue"], "in": [], "out": ["Red"]},
            "bobby": {"both": ["Red"], "in": [], "out": []},
            "takadmin": {"both": ["Blue"], "in": [], "out": []},
        }
        self.passwords = {"alice": PASSWORD, "takadmin": PASSWORD, "bobby": PASSWORD}
        self.admins = {"takadmin"}
        self.certs = [
            {"id": 1, "hash": "ab" * 32, "serialNumber": "1A2B", "subjectDn": "CN=alice,OU=TAK", "userDn": "alice",
             "clientUid": "ANDROID-1", "issuanceDate": "2026-01-01T00:00:00.0Z",
             "expirationDate": "2099-01-01T00:00:00.0Z", "revocationDate": None},
            {"id": 2, "hash": "cd" * 32, "serialNumber": "3C4D", "subjectDn": "CN=bobby,OU=TAK", "userDn": "bobby",
             "clientUid": None, "issuanceDate": "2026-02-01T00:00:00.0Z",
             "expirationDate": "2099-01-01T00:00:00.0Z", "revocationDate": None},
        ]  # fmt: skip
        self.subscriptions = [{"clientUid": "ANDROID-1", "subscriptionUid": "sub-1", "callsign": "ALPHA"}]
        self.deleted_subscriptions = []
        self.revoked_hashes = []

    def install(self, fake: FakeTak):
        fake.route("GET", "/Marti/api/version", lambda r: "TAK Server 5.8-RELEASE-69-HEAD")
        fake.route("GET", "/Marti/api/node/id", lambda r: "node-123")
        fake.route("GET", f"{UM}/list-users", lambda r: [{"username": u} for u in self.users])
        fake.route("GET", f"{UM}/list-groupnames", lambda r: [{"groupname": g} for g in self._groups()])
        fake.route("GET", f"{UM}/users-in-group/{{g}}", self._in_group)
        fake.route("GET", f"{UM}/get-groups-for-user/{{u}}", self._for_user)
        fake.route("POST", f"{UM}/new-user", self._new_user)
        fake.route("PUT", f"{UM}/update-groups", self._update_groups)
        fake.route("PUT", f"{UM}/change-user-password", self._password)
        fake.route("DELETE", f"{UM}/delete-user/{{u}}", self._delete_user)
        fake.route("GET", "/Marti/api/groups/all", self._groups_all)
        fake.route("GET", "/Marti/api/certadmin/cert", lambda r: envelope(self.certs))
        fake.route("DELETE", "/Marti/api/certadmin/cert/{h}", self._revoke)
        fake.route("GET", "/Marti/api/subscriptions/all", lambda r: envelope(self.subscriptions))
        fake.route("DELETE", "/Marti/api/subscriptions/delete/{s}", self._drop)
        fake.route("GET", "/Marti/api/tls/config", self._basic(admin_only=False))
        fake.route("GET", "/Marti/api/security/isSecure", self._basic(admin_only=True))

    def _groups(self):
        names = set()
        for m in self.users.values():
            names.update(m["both"], m["in"], m["out"])
        return sorted(names)

    def _in_group(self, request):
        g = unquote(request.url.path.rsplit("/", 1)[1])
        body = {"groupname": g, "usersInGroupList": [], "usersInGroupListIN": [], "usersInGroupListOUT": []}
        for u, m in self.users.items():
            for key, field in (("both", "usersInGroupList"), ("in", "usersInGroupListIN"), ("out", "usersInGroupListOUT")):
                if g in m[key]:
                    body[field].append(u)
        return body

    def _for_user(self, request):
        u = unquote(request.url.path.rsplit("/", 1)[1])
        m = self.users.get(u)
        if m is None:
            return (500, "no user")
        return {"username": u, "groupList": m["both"], "groupListIN": m["in"], "groupListOUT": m["out"]}

    def _new_user(self, request):
        body = json.loads(request.content)
        self.users[body["username"]] = {"both": body.get("groupList") or [], "in": [], "out": []}
        self.passwords[body["username"]] = body["password"]
        return None

    def _update_groups(self, request):
        body = json.loads(request.content)
        self.users[body["username"]] = {
            "both": body["groupList"], "in": body["groupListIN"], "out": body["groupListOUT"]
        }  # fmt: skip
        return None

    def _password(self, request):
        body = json.loads(request.content)
        self.passwords[body["username"]] = body["password"]
        return None

    def _delete_user(self, request):
        self.users.pop(unquote(request.url.path.rsplit("/", 1)[1]), None)
        return None

    def _groups_all(self, request):
        rows = []
        for g in self._groups():
            for d in ("IN", "OUT"):
                rows.append({"name": g, "direction": d, "type": "SYSTEM", "bitpos": 2, "created": "2026-01-01"})
        return envelope(rows)

    def _revoke(self, request):
        h = request.url.path.rsplit("/", 1)[1]
        for cert in self.certs:
            if cert["hash"] == h:
                cert["revocationDate"] = "2026-11-27T00:00:00.0Z"
                self.revoked_hashes.append(h)
                return envelope(cert)
        return (404, "no cert")

    def _drop(self, request):
        s = request.url.path.rsplit("/", 1)[1]
        self.deleted_subscriptions.append(s)
        self.subscriptions = [x for x in self.subscriptions if x["subscriptionUid"] != s]
        return envelope(s)

    def _basic(self, admin_only):
        def handler(request):
            header = request.headers.get("authorization", "")
            if not header.startswith("Basic "):
                return (401, "")
            user, _, password = base64.b64decode(header[6:]).decode().partition(":")
            if self.passwords.get(user) != password:
                return (401, "")
            if admin_only and user not in self.admins:
                return (403, "")
            return "<certificateConfig/>" if not admin_only else "true"

        return handler


@pytest.fixture
def tak(app, tmp_path):
    app.config.update(
        RAVEN_TAK_SERVER_MODE=True,
        RAVEN_TAK_HELPER_SOCKET=str(tmp_path / "no-helper.sock"),
        RAVEN_TAK_HOME=str(tmp_path / "opt-tak"),
        RAVEN_TAK_ADMIN_CERT=str(tmp_path / "missing.pem"),
    )
    _version_cache.clear()
    state = TakState()
    fake = FakeTak()
    state.install(fake)
    fake.install()
    state.fake = fake
    yield state
    fake.uninstall()
    _version_cache.clear()


def _login(app, username, password):
    client = app.test_client()
    token = client.get("/api/login", json={}).json["response"]["csrf_token"]
    r = client.post("/api/login", json={"username": username, "password": password}, headers={"X-CSRFToken": token})
    return client, token, r


# ------------------------------------------------------------------------- features/status


def test_features_off_without_tak_mode(auth):
    body = auth.get("/api/features").json
    assert body["takServer"] is False and "tak" not in body


def test_features_in_tak_mode(tak, auth):
    body = auth.get("/api/features").json
    assert body["takServer"] is True
    assert body["tak"]["login"] is True
    assert body["tak"]["version"] == "5.8-RELEASE-69"
    caps = set(body["tak"]["capabilities"])
    assert caps <= CONTRACT_CAPABILITIES
    assert caps == CONTRACT_CAPABILITIES - {"certs.create"}  # no helper socket


def test_capabilities_are_exactly_the_contract_names():
    assert set(ALWAYS) | set(HELPER) == CONTRACT_CAPABILITIES


def test_capabilities_with_helper(tak, app, tmp_path):
    sock = tmp_path / "helper.sock"
    sock.write_text("")
    app.config["RAVEN_TAK_HELPER_SOCKET"] = str(sock)
    app.config["RAVEN_TAK_CAPABILITIES_DISABLED"] = "video.edit"
    from raven.tak.capabilities import capabilities

    caps = set(capabilities(app))
    assert "certs.create" in caps and "video.edit" not in caps


def test_tak_status(tak, auth):
    body = auth.get("/api/tak/status").json
    assert body["connected"] is True
    assert body["version"] == "5.8-RELEASE-69"
    assert body["node_id"] == "node-123"
    assert body["error"] is None
    assert body["feed"]["connected"] is False
    assert body["admin_cert_expires"] is None
    assert set(body) >= {"url", "auth"}


def test_tak_status_unreachable(tak, auth):
    tak.fake.route("GET", "/Marti/api/version", lambda r: (503, "down"))
    body = auth.get("/api/tak/status").json
    assert body["connected"] is False and "503" in body["error"]


def test_tak_status_404_outside_tak_mode(auth):
    assert auth.get("/api/tak/status").status_code == 404


def test_raven_only_endpoints_409(tak, auth):
    for path in ("/api/truststore", "/api/ssl/start", "/api/tcp/stop"):
        r = auth.get(path)
        assert r.status_code == 409 and r.json["tak_mode"] is True, path
    r = auth.get("/api/certificates/enrollment_blocks")
    assert r.status_code == 409 and r.json["tak_mode"] is True


# ------------------------------------------------------------------------------- users


def test_users_list_from_tak(tak, auth):
    body = auth.get("/api/users?per_page=50").json
    by_name = {u["username"]: u for u in body["results"]}
    alice = by_name["alice"]
    assert alice["source"] == "tak"
    assert alice["groups_in"] == ["Blue"]
    assert alice["groups_out"] == ["Blue", "Red"]
    assert alice["web_access"] is False
    assert by_name["TestUser"]["source"] == "raven" and by_name["TestUser"]["web_access"] is True
    assert body["total"] == len(body["results"]) == 4


def test_create_user_in_tak(tak, auth):
    with auth.app.app_context():
        auth.app.security.datastore.find_or_create_role("user")
        db.session.commit()
    r = auth.client.post(
        "/api/user/add",
        json={"username": "charlie", "password": PASSWORD, "confirm_password": PASSWORD, "groups": ["Blue"]},
        headers=auth.headers,
    )
    assert r.status_code == 200, r.json
    assert tak.users["charlie"]["both"] == ["Blue"]
    with auth.app.app_context():
        assert db.session.query(User).filter_by(username="charlie").first() is None  # no web access asked


def test_create_user_weak_password(tak, auth):
    r = auth.client.post(
        "/api/user/add",
        json={"username": "charlie", "password": "short", "confirm_password": "short"},
        headers=auth.headers,
    )
    assert r.status_code == 400 and "charlie" not in tak.users


def test_delete_and_password_in_tak(tak, auth):
    r = auth.client.post("/api/user/password/reset", json={"username": "bobby", "new_password": "N3w-Password-4567!"},
                         headers=auth.headers)  # fmt: skip
    assert r.status_code == 200, r.json
    assert tak.passwords["bobby"] == "N3w-Password-4567!"
    r = auth.client.post("/api/user/delete", json={"username": "bobby"}, headers=auth.headers)
    assert r.status_code == 200 and "bobby" not in tak.users


def test_deactivate_tak_user_is_409(tak, auth):
    r = auth.client.post("/api/user/deactivate", json={"username": "alice"}, headers=auth.headers)
    assert r.status_code == 409 and r.json["tak_mode"] is True


def test_user_groups(tak, auth):
    body = auth.get("/api/users/groups?username=alice").json
    assert {(g["group_name"], g["direction"]) for g in body["results"]} == {
        ("Blue", "IN"), ("Blue", "OUT"), ("Red", "OUT")
    }  # fmt: skip
    r = auth.client.put(
        "/api/users/groups", json={"username": "alice", "groups": ["Red"], "direction": "IN"}, headers=auth.headers
    )
    assert r.status_code == 200
    assert "Red" in tak.users["alice"]["both"]


# ------------------------------------------------------------------------------ groups


def test_groups_list(tak, auth):
    body = auth.get("/api/groups?per_page=20").json
    by_name = {g["name"]: g for g in body["results"]}
    assert set(by_name) == {"Blue", "Red"}
    assert by_name["Blue"]["direction"] == "both"
    assert by_name["Blue"]["source"] == "tak"
    assert {u["username"] for u in by_name["Red"]["users"]} == {"alice", "bobby"}


def test_group_member_remove(tak, auth):
    r = auth.client.delete("/api/groups/members?username=alice&group_name=Red&direction=OUT", headers=auth.headers)
    assert r.status_code == 200
    assert tak.users["alice"]["out"] == []


def test_group_policy_is_409(tak, auth):
    r = auth.client.patch("/api/groups/policy", json={"name": "Blue"}, headers=auth.headers)
    assert r.status_code == 409 and r.json["tak_mode"] is True
    r = auth.client.post("/api/groups", json={"name": "New"}, headers=auth.headers)
    assert r.status_code == 409


# ------------------------------------------------------------------------- certificates


def test_certificates_list(tak, auth):
    body = auth.get("/api/certificates").json
    first = {c["username"]: c for c in body["results"]}["alice"]
    assert first["source"] == "tak"
    assert first["hash"] == "ab" * 32 and first["serialNumber"] == "1A2B"
    assert first["status"] == "valid" and first["eud_uid"] == "ANDROID-1"


def test_revoke_by_hash(tak, auth):
    r = auth.client.post("/api/certificates/revoke", json={"hash": "cd" * 32, "reason": "unspecified"},
                         headers=auth.headers)  # fmt: skip
    assert r.status_code == 200, r.json
    assert tak.revoked_hashes == ["cd" * 32]
    assert r.json["revoked"][0]["status"] == "revoked"


def test_revoke_falls_back_to_serial(tak, auth):
    # no hash
    r = auth.client.post("/api/certificates/revoke", json={"serial": "1a2b"}, headers=auth.headers)
    assert r.status_code == 200, r.json
    assert tak.revoked_hashes == ["ab" * 32]
    # unknown hash, known serial
    r = auth.client.post("/api/certificates/revoke", json={"hash": "ef" * 32, "serial": "3C4D"},
                         headers=auth.headers)  # fmt: skip
    assert r.status_code == 200, r.json
    assert tak.revoked_hashes == ["ab" * 32, "cd" * 32]


def test_revoke_with_password_reset(tak, auth):
    before = tak.passwords["bobby"]
    r = auth.client.post("/api/certificates/revoke", json={"hash": "cd" * 32, "reset_password": True},
                         headers=auth.headers)  # fmt: skip
    assert r.status_code == 200, r.json
    assert r.json["password_reset"] == {"bobby": True}
    assert tak.passwords["bobby"] != before


def test_revoke_unknown(tak, auth):
    r = auth.client.post("/api/certificates/revoke", json={"hash": "ef" * 32}, headers=auth.headers)
    assert r.status_code == 404


# ----------------------------------------------------------------------------- EUDs


def test_eud_disconnect(tak, auth):
    r = auth.client.post("/api/eud/disconnect", json={"uid": "ANDROID-1"}, headers=auth.headers)
    assert r.status_code == 200 and r.json["disconnected"] == 1
    assert tak.deleted_subscriptions == ["sub-1"]
    r = auth.client.post("/api/eud/disconnect", json={"uid": "ANDROID-1"}, headers=auth.headers)
    assert r.status_code == 404


def test_eud_list_annotated(tak, auth, app):
    from raven.models.EUD import EUD

    with app.app_context():
        for uid in ("ANDROID-1", "ANDROID-2"):
            eud = EUD()
            eud.uid = uid
            eud.callsign = uid
            db.session.add(eud)
        db.session.commit()
    body = auth.get("/api/eud?per_page=10").json
    status = {row["uid"]: row["connected"] for row in body["results"]}
    assert status == {"ANDROID-1": True, "ANDROID-2": False}


# ---------------------------------------------------------------------------- web login


def test_tak_admin_logs_in_as_administrator(tak, app):
    client, token, r = _login(app, "takadmin", PASSWORD)
    assert r.status_code == 200, r.get_data(as_text=True)
    with app.app_context():
        row = db.session.query(User).filter_by(username="takadmin").one()
        assert row.source == "tak" and row.site_access is True and row.password is None
        assert row.has_role("administrator")
    assert client.get("/api/users", json={}).status_code == 200


def test_tak_user_without_web_access(tak, app):
    _, _, r = _login(app, "alice", PASSWORD)
    assert r.status_code == 400
    with app.app_context():
        row = db.session.query(User).filter_by(username="alice").one()
        assert row.source == "tak" and row.site_access is False and not row.has_role("administrator")


def test_tak_wrong_password(tak, app):
    _, _, r = _login(app, "takadmin", "wrong-password")
    assert r.status_code == 400
    _, _, r = _login(app, "nobody", "wrong-password")
    assert r.status_code == 400
    with app.app_context():
        assert db.session.query(User).filter(User.username.in_(["takadmin", "nobody"])).count() == 0


def test_tak_admin_demoted_in_tak(tak, app):
    assert _login(app, "takadmin", PASSWORD)[2].status_code == 200
    tak.admins.clear()
    _login(app, "takadmin", PASSWORD)
    with app.app_context():
        row = db.session.query(User).filter_by(username="takadmin").one()
        assert not row.has_role("administrator")


def test_tak_login_disabled(tak, app):
    app.config["RAVEN_TAK_LOGIN_ENABLE"] = False
    _, _, r = _login(app, "takadmin", PASSWORD)
    assert r.status_code == 400


def test_raven_account_uses_raven_password(tak, app):
    with app.app_context():
        ds = app.security.datastore
        ds.find_or_create_role("administrator")
        ds.create_user(username="alice", password=hash_password("RavenPass1!"), roles=["administrator"])
        db.session.commit()
    assert _login(app, "alice", PASSWORD)[2].status_code == 400
    assert _login(app, "alice", "RavenPass1!")[2].status_code == 200
    assert not any(path == "/Marti/api/tls/config" for _, path, _ in tak.fake.calls)


def test_tak_unreachable_login(tak, app):
    tak.fake.route("GET", "/Marti/api/tls/config", lambda r: (502, "down"))
    _, _, r = _login(app, "takadmin", PASSWORD)
    assert r.status_code == 400


def test_tak_admin_takes_over_the_switched_off_default_account(tak, app, monkeypatch):
    """A TAK admin named like Raven's unused default account can sign in; a TAK user or a Raven
    account an administrator switched off can't."""
    monkeypatch.setattr("raven.app.FIRST_ADMIN_USERNAMES", ("takadmin", "alice"))
    from raven.models.user import User

    with app.app_context():
        ds = app.security.datastore
        ds.find_or_create_role("administrator")
        for name in ("takadmin", "alice"):
            ds.create_user(
                username=name, password=hash_password("password"), roles=["administrator"],
                active=False, force_password_change=True,
            )
        db.session.commit()

    assert _login(app, "takadmin", "password")[2].status_code == 400  # TAK's password, not the default
    assert _login(app, "alice", PASSWORD)[2].status_code == 400  # not a TAK admin
    assert _login(app, "takadmin", PASSWORD)[2].status_code == 200
    with app.app_context():
        rows = {u.username: u for u in User.query}
        assert rows["takadmin"].source == "tak" and rows["takadmin"].password is None
        assert not rows["alice"].active and rows["alice"].source is None
        rows["takadmin"].active = False
        db.session.commit()
    assert _login(app, "takadmin", PASSWORD)[2].status_code == 400  # switched off by an administrator
