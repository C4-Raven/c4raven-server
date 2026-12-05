"""The default administrator (known password) is made only on a new database. A server in use with
nobody left in the administrator role gets none; `flask raven create-admin` is the way back in.
The API can't remove the last administrator: an administrator can't delete, deactivate or demote
their own account, so the caller always remains one."""

import pytest
from flask_security import hash_password, verify_password
from sqlalchemy import select

from raven import app as raven_app
from raven.extensions import db
from raven.models.AuditEvent import AuditEvent
from raven.models.user import User


def _roles(app):
    datastore = app.security.datastore
    datastore.find_or_create_role(name="user", permissions={"user-read", "user-write"})
    datastore.find_or_create_role(name="administrator", permissions={"administrator"})
    db.session.commit()
    return datastore


def _add(app, username, **kwargs):
    user = app.security.datastore.create_user(
        username=username, password=hash_password("somebody-long"), **kwargs
    )
    db.session.commit()
    return user


def _admins():
    users = db.session.execute(select(User)).scalars()
    return sorted(u.username for u in users if u.has_role("administrator"))


@pytest.mark.parametrize("tak", [False, True])
def test_new_database_gets_the_default_admin(app, tak):
    app.config["RAVEN_TAK_SERVER_MODE"] = tak
    with app.app_context():
        _roles(app)
        raven_app.ensure_first_admin(app)
        admin = app.security.datastore.find_user(username="Admin")
        assert _admins() == ["Admin"]
        assert admin.force_password_change and admin.is_unchanged_default("password")


def test_the_federation_system_account_alone_is_still_a_new_database(app):
    with app.app_context():
        _roles(app)
        _add(app, app.config["RAVEN_FEDHUB_FEDERATE_USERNAME"], active=False)
        raven_app.ensure_first_admin(app)
        assert _admins() == ["Admin"]


@pytest.mark.parametrize("tak", [False, True])
@pytest.mark.parametrize(
    "existing",
    [
        {"username": "bob"},
        {"username": "bob", "active": False},
        # An active account under the system account's name is somebody's
        {"username": "Server"},
    ],
)
def test_a_server_in_use_never_gets_a_default_admin(app, tak, existing):
    app.config["RAVEN_TAK_SERVER_MODE"] = tak
    with app.app_context():
        _roles(app)
        _add(app, **existing)
        raven_app.ensure_first_admin(app)
        raven_app.ensure_first_admin(app)
        assert _admins() == []
        assert db.session.execute(select(User.id).where(User.username == "Admin")).first() is None


def test_deleting_every_admin_then_restarting_makes_no_new_one(app):
    with app.app_context():
        datastore = _roles(app)
        raven_app.ensure_first_admin(app)  # first start
        _add(app, "bob", roles=["user"])
        datastore.delete_user(datastore.find_user(username="Admin"))
        db.session.commit()

        raven_app.ensure_first_admin(app)  # restart
        assert _admins() == []
        assert sorted(db.session.execute(select(User.username)).scalars()) == ["bob"]


def test_an_existing_admin_is_left_alone(app):
    with app.app_context():
        _roles(app)
        _add(app, "boss", roles=["administrator"])
        raven_app.ensure_first_admin(app)
        assert _admins() == ["boss"]


def test_create_admin_command_recovers_a_locked_out_server(app):
    with app.app_context():
        _roles(app)
        _add(app, "Admin", roles=["user"])  # somebody's account: never promoted
    result = app.test_cli_runner().invoke(args=["raven", "create-admin"])
    assert result.exit_code == 0, result.output
    password = result.output.split("with the password '")[1].split("'")[0]
    assert len(password) >= 20

    with app.app_context():
        datastore = app.security.datastore
        assert _admins() == ["administrator"]
        admin = datastore.find_user(username="administrator")
        assert verify_password(password, admin.password)
        assert admin.force_password_change
        assert not admin.is_unchanged_default(password)
        assert not datastore.find_user(username="Admin").has_role("administrator")
        event = db.session.execute(select(AuditEvent)).scalars().one()
        assert (event.action, event.username, event.actor) == (
            "user_created", "administrator", "command line",
        )

    # A second run adds another account rather than touching the first
    assert app.test_cli_runner().invoke(args=["raven", "create-admin"]).exit_code == 0
    with app.app_context():
        assert _admins() == ["RavenAdmin", "administrator"]
    # Every first-administrator name taken: nothing made
    assert app.test_cli_runner().invoke(args=["raven", "create-admin"]).exit_code == 1


def test_create_admin_command_refuses_in_tak_mode(app):
    app.config["RAVEN_TAK_SERVER_MODE"] = True
    result = app.test_cli_runner().invoke(args=["raven", "create-admin"])
    assert result.exit_code == 1
    with app.app_context():
        assert _admins() == []


def test_the_last_admin_cannot_remove_themselves(auth):
    with auth.app.app_context():
        _roles(auth.app)
        _add(auth.app, "other", roles=["administrator"])

    def post(path, body):
        return auth.client.post(path, json=body, headers=auth.headers)

    # Other administrators can be demoted, deactivated and deleted...
    assert post("/api/user/role", {"username": "other", "roles": ["user"]}).status_code == 200
    assert post("/api/user/deactivate", {"username": "other"}).status_code == 200
    assert post("/api/user/delete", {"username": "other"}).status_code == 200
    # ...but not the caller, who is now the last one
    me = auth.username
    for path, body in (
        ("/api/user/role", {"username": me, "roles": ["user"]}),
        ("/api/user/deactivate", {"username": me}),
        ("/api/user/delete", {"username": me}),
        ("/api/user/site_access/revoke", {"username": me}),
    ):
        assert post(path, body).status_code == 400, path
    with auth.app.app_context():
        me_user = auth.app.security.datastore.find_user(username=me)
        assert _admins() == [me] and me_user.active and me_user.site_access
