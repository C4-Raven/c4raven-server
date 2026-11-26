"""TAK Server mode runs only the web UI and Raven's extras: none of Raven's own TAK server
(device Marti API, CA, enrollment and onboarding) is served or created."""

import os

import pytest

from raven.defaultconfig import DefaultConfig
from raven.extensions import apscheduler
from tests.conftest import AuthActions


@pytest.fixture
def tak_mode_on(monkeypatch):
    # Set before the app is built, as config.yml does on a real TAK-mode install
    monkeypatch.setattr(DefaultConfig, "RAVEN_TAK_SERVER_MODE", True)


@pytest.fixture
def tak_app(tak_mode_on, app):
    assert app.config["RAVEN_TAK_SERVER_MODE"] is True
    return app


@pytest.fixture
def tak_auth(tak_app):
    return AuthActions(tak_app, tak_app.test_client())


def test_raven_marti_api_is_not_served(tak_app):
    client = tak_app.test_client()
    for path in ("/Marti/api/version/config", "/Marti/api/tls/config", "/Marti/api/missions", "/Marti/vcm"):
        assert client.get(path).status_code == 404, path
    rules = {rule.rule for rule in tak_app.url_map.iter_rules()}
    assert not [r for r in rules if r.startswith("/Marti")]
    assert "/api/features" in rules and "/api/tak/status" in rules


def test_raven_marti_api_still_served_outside_tak_mode(app):
    rules = {rule.rule for rule in app.url_map.iter_rules()}
    assert "/Marti/api/tls/config" in rules


def test_enrollment_qr_and_onboarding_answer_tak_mode(tak_auth):
    for method, path in (
        ("post", "/api/atak_qr_string"),
        ("post", "/api/vpn_qr_string"),
        ("get", "/api/itak_qr_string"),
    ):
        r = getattr(tak_auth.client, method)(path, json={"host": "10.0.0.5"}, headers=tak_auth.headers)
        assert r.status_code == 409, path
        assert r.json["tak_mode"] is True
    assert tak_auth.client.get("/api/onboard/anything").status_code == 404


def test_ca_cli_commands_refuse(tak_app):
    runner = tak_app.test_cli_runner()
    for args in (["raven", "create-ca"], ["raven", "issue-server-certificate"], ["raven", "issue-certificate", "x"]):
        result = runner.invoke(args=args)
        assert result.exit_code == 1, args
    assert not os.path.exists(os.path.join(tak_app.config["RAVEN_CA_FOLDER"], "ca.pem"))


def test_crl_and_group_expiry_jobs_do_nothing(tak_app, monkeypatch):
    from raven import cert_revocation, group_policy
    from raven.blueprints import scheduled_jobs

    def boom(*args, **kwargs):
        raise AssertionError("must not run in TAK Server mode")

    monkeypatch.setattr(apscheduler, "app", tak_app, raising=False)
    monkeypatch.setattr(cert_revocation, "ensure_crl", boom)
    monkeypatch.setattr(group_policy, "expire_memberships", boom)
    scheduled_jobs.refresh_crl()
    scheduled_jobs.expire_group_memberships()
