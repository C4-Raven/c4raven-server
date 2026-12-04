"""The first administrator account is "Admin", and its name causes no trouble next to others."""

import base64

import pytest
import yaml
from flask_security import hash_password, lookup_identity
from sqlalchemy import select

from raven import app as raven_app
from raven.config_file import default_config_dict
from raven.extensions import db
from raven.models.user import User


def _add(app, username, **kwargs):
    user = app.security.datastore.create_user(
        username=username, password=hash_password("somebody"), **kwargs
    )
    db.session.commit()
    return user


def _usernames():
    return sorted(db.session.execute(select(User.username)).scalars())


@pytest.mark.parametrize(
    "existing, created",
    [
        ([], "Admin"),
        (["Admin"], "administrator"),
        (["admin"], "administrator"),
        (["Admin", "administrator"], "RavenAdmin"),
        (["Admin", "administrator", "ravenadmin"], None),
    ],
)
def test_first_admin_takes_a_free_username(app, existing, created):
    with app.app_context():
        datastore = app.security.datastore
        datastore.find_or_create_role("administrator")
        for username in existing:
            _add(app, username)
        raven_app.create_first_admin(datastore)
        db.session.commit()

        assert _usernames() == sorted(existing + ([created] if created else []))
        # Nobody's own account was promoted
        for username in existing:
            assert not datastore.find_user(username=username).has_role("administrator")
        if created:
            admin = datastore.find_user(username=created)
            assert admin.has_role("administrator") and admin.force_password_change


def test_sign_in_ignores_case_but_prefers_the_exact_name(app):
    with app.app_context(), app.test_request_context():
        first = _add(app, "Admin").id
        assert lookup_identity("admin").id == first
        second = _add(app, "admin").id
        assert lookup_identity("admin").id == second
        assert lookup_identity("Admin").id == first


def test_first_admin_is_an_ordinary_account_on_a_new_server(app):
    assert default_config_dict()["RAVEN_PROTECTED_USERNAMES"] == ["Server"]
    with app.app_context():
        assert _add(app, "Server").serialize()["protected"] is True


@pytest.mark.parametrize(
    "saved, expected",
    [({}, ["Server", "Admin"]), ({"RAVEN_PROTECTED_USERNAMES": ["Server"]}, ["Server"])],
)
def test_an_old_config_file_keeps_admin_protected(app, saved, expected, tmp_path, monkeypatch):
    monkeypatch.delenv("RAVEN_PROTECTED_USERNAMES", raising=False)
    monkeypatch.setitem(app.config, "RAVEN_DATA_FOLDER", str(tmp_path))
    (tmp_path / "config.yml").write_text(yaml.safe_dump(saved))
    assert raven_app._load_config_yml(app)
    assert app.config["RAVEN_PROTECTED_USERNAMES"] == expected


def test_the_default_password_is_only_good_for_changing_it(app):
    from raven.blueprints.marti_api.certificate_enrollment_api import basic_auth
    from raven.eud_handler.EudHandler import authenticate_eud_credentials

    raven_app._init_force_password_change(app)
    with app.app_context():
        app.security.datastore.find_or_create_role("administrator")
        raven_app.create_first_admin(app.security.datastore)
        _add(app, "newuser", force_password_change=True)  # password "somebody"
        db.session.commit()

    client = app.test_client()
    login = client.post("/api/login", json={"username": "Admin", "password": "password"})
    assert login.status_code == 200 and login.json["response"]["force_password_change"] is True
    added = client.post("/api/user/add", json={
        "username": "backdoor", "password": "a-long-password", "confirm_password": "a-long-password",
        "roles": ["administrator"],
    }, headers={"X-CSRFToken": login.json["response"]["csrf_token"]})
    assert added.status_code == 403
    with app.app_context():
        assert "backdoor" not in _usernames()

    def basic(username, password):
        token = base64.b64encode(f"{username}:{password}".encode()).decode()
        with app.test_request_context():
            return basic_auth(f"Basic {token}")

    # No device enrollment or streaming with it either...
    assert basic("Admin", "password") is False
    with app.app_context():
        assert authenticate_eud_credentials(app, "Admin", "password") is None
        # ...but a user an administrator just added can enroll before their first web sign-in
        assert authenticate_eud_credentials(app, "newuser", "somebody").username == "newuser"
    assert basic("newuser", "somebody") == "newuser"
