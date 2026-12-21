"""The Users page does not list the Federation Hub's device accounts.

The bridge creates an inactive "fed-<callsign>" account for every federated
device so it can be put in groups (FederationHubDaemon._ensure_federated_user).
GET /api/users leaves those out unless asked with include_federated=true; a
lookup by username still finds one; /api/users/all (the Groups member picker)
keeps them.
"""

import time

import pytest
from flask import Flask
from flask_security import Security, SQLAlchemyUserDatastore, hash_password
from flask_security.models import fsqla_v3 as fsqla

from raven.defaultconfig import DefaultConfig
from raven.extensions import babel, db

try:
    fsqla.FsModels.set_db_info(db)
except Exception:
    pass

from raven.blueprints.raven_api.user_api import user_api_blueprint  # noqa: E402

PEER = "peer-server-id"


@pytest.fixture
def admin(tmp_path):
    app = Flask("raven-test")
    app.config.from_object(DefaultConfig)
    app.config.update(
        TESTING=True,
        SECRET_KEY="test",
        SQLALCHEMY_DATABASE_URI=f"sqlite:///{tmp_path / 'test.db'}",
        RAVEN_DATA_FOLDER=str(tmp_path),
        RAVEN_ENABLE_LDAP=False,
        SECURITY_TWO_FACTOR=False,
        SECURITY_CSRF_PROTECT_MECHANISMS=[],
        WTF_CSRF_ENABLED=False,
        SECURITY_PASSWORD_HASH="plaintext",
        SECURITY_USER_IDENTITY_ATTRIBUTES=[
            {"username": {"mapper": lambda x: x, "case_insensitive": True}}
        ],
    )
    db.init_app(app)
    babel.init_app(app)

    from raven.models.EUD import EUD
    from raven.models.role import Role
    from raven.models.user import User
    from raven.models.WebAuthn import WebAuthn

    app.security = Security(app, SQLAlchemyUserDatastore(db, User, Role, WebAuthn))
    app.register_blueprint(user_api_blueprint)

    with app.app_context():
        db.create_all()
        ds = app.security.datastore
        ds.find_or_create_role("administrator")
        ds.find_or_create_role("user")
        ds.create_user(username="admin", password=hash_password("x"), roles=["administrator"])
        alice = ds.create_user(username="alice", password=hash_password("x"), roles=["user"])
        # What the bridge creates for a federated device: inactive, no role.
        fed = ds.create_user(username="fed-BLUE FIRE", password=hash_password("x"), active=False)
        db.session.commit()
        db.session.add(EUD(uid="local-1", callsign="ALICE", user_id=alice.id, last_status="Connected"))
        db.session.add(EUD(uid="S-1-5-21-0000-1001", callsign="BLUE FIRE", federated_from=PEER, user_id=fed.id))
        db.session.commit()
        uniquifier = ds.find_user(username="admin").fs_uniquifier

    client = app.test_client()
    with client.session_transaction() as session:
        session["_user_id"] = uniquifier
        session["_fresh"] = True
        session["fs_cc"] = "set"
        session["fs_paa"] = time.time()
    yield client

    with app.app_context():
        db.session.remove()
        db.drop_all()


def usernames(r):
    assert r.status_code == 200, r.json
    body = r.json
    return sorted(u["username"] for u in (body["results"] if isinstance(body, dict) else body))


def test_users_page_leaves_federated_accounts_out(admin):
    assert usernames(admin.get("/api/users")) == ["admin", "alice"]
    assert admin.get("/api/users").json["total"] == 2


def test_include_federated_shows_them(admin):
    assert usernames(admin.get("/api/users", query_string={"include_federated": "true"})) == [
        "admin",
        "alice",
        "fed-BLUE FIRE",
    ]


def test_lookup_by_username_still_finds_one(admin):
    assert usernames(admin.get("/api/users", query_string={"username": "fed-BLUE FIRE"})) == ["fed-BLUE FIRE"]


def test_groups_member_picker_keeps_them(admin):
    # /api/users/all feeds the Groups page's "add member" list, which is the
    # one place an administrator has to be able to reach a federated account.
    assert usernames(admin.get("/api/users/all")) == ["admin", "alice", "fed-BLUE FIRE"]


def by_name(r):
    return {u["username"]: u for u in r.json["results"]}


def test_users_carry_online_and_federated_from(admin):
    """The Users page's green dot and "Federated from" badge."""
    users = by_name(admin.get("/api/users", query_string={"include_federated": "true"}))
    assert users["alice"]["online"] is True
    assert users["alice"]["federated_from"] is None
    assert users["admin"]["online"] is False  # no devices
    fed = users["fed-BLUE FIRE"]
    assert fed["online"] is False
    assert fed["federated_from"] == PEER
    assert "federated_from_name" in fed


def test_federated_online_follows_last_heard():
    """A federated device is online while its partner relays it (heard in the last 10 min)."""
    from datetime import datetime, timedelta, timezone

    from raven.models.EUD import EUD
    from raven.models.user import _eud_online

    now = datetime.now(timezone.utc)
    recent = EUD(uid="f1", federated_from=PEER, last_event_time=now - timedelta(minutes=2))
    old = EUD(uid="f2", federated_from=PEER, last_event_time=now - timedelta(minutes=30))
    naive = EUD(uid="f3", federated_from=PEER, last_rx_at=(now - timedelta(seconds=30)).replace(tzinfo=None))
    gone = EUD(uid="f4", federated_from=PEER, last_status="Disconnected", last_event_time=now)
    never = EUD(uid="f5", federated_from=PEER)
    assert _eud_online(recent) is True
    assert _eud_online(old) is False
    assert _eud_online(naive) is True
    assert _eud_online(gone) is False
    assert _eud_online(never) is False
    # Local devices still go by the live connection only.
    assert _eud_online(EUD(uid="l1", last_status="Connected")) is True
    assert _eud_online(EUD(uid="l2", last_status="Disconnected", last_event_time=now)) is False


def test_phone_carried_by_the_mesh_is_online_while_heard():
    """A phone with no LTE whose Meshtastic radio carries it (transport "mesh") is online for 15
    minutes after it was last heard, and the account says it's online over the mesh only."""
    from datetime import datetime, timedelta, timezone

    from raven.models.EUD import EUD
    from raven.models.user import User, _eud_online

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    heard = EUD(uid="m1", last_status="Disconnected", connection_transport="mesh")
    heard.mesh_rx_at = now  # the column comes with feat/mesh-serial
    stale = EUD(uid="m2", connection_transport="mesh", last_rx_at=now)
    stale.mesh_rx_at = now - timedelta(minutes=20)
    tls_gone = EUD(uid="m3", last_status="Disconnected", connection_transport="tls", last_rx_at=now)
    assert _eud_online(heard) is True
    assert _eud_online(stale) is False
    assert _eud_online(tls_gone) is False

    assert User(euds=[heard])._presence()["online_via_mesh"] is True
    live = EUD(uid="m4", last_status="Connected", connection_transport="tls")
    both = User(euds=[heard, live])._presence()
    assert both["online"] is True and both["online_via_mesh"] is False
    assert User(euds=[stale])._presence()["online_via_mesh"] is False
