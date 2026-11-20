"""A fresh install points at no Federation Hub and makes no hub calls; servers that relied on the
old built-in hub keep it (written into config.yml once)."""

import socket

import pytest
import yaml

from raven import fedhub_names
from raven.config_file import default_config_dict
from raven.defaultconfig import DefaultConfig
from raven.fedhub_settings import (
    LEGACY_BROKER_ADDRESS,
    HubNotConfigured,
    apply_legacy_defaults,
    bridge_configured,
    hub_api_configured,
    legacy_changes,
)

# A logged-in administrator client on the shared app fixture
from tests.test_fedhub_names import admin  # noqa: F401

FEDHUB_KEYS = (
    "RAVEN_FEDHUB_ENABLE",
    "RAVEN_FEDHUB_FEDERATE_ENABLE",
    "RAVEN_FEDHUB_API_ADDRESS",
    "RAVEN_FEDHUB_BROKER_ADDRESS",
)


def test_fresh_config_points_at_no_hub():
    conf = default_config_dict()
    assert conf["RAVEN_FEDHUB_ENABLE"] is False
    assert conf["RAVEN_FEDHUB_FEDERATE_ENABLE"] is False
    assert conf["RAVEN_FEDHUB_API_ADDRESS"] == ""
    assert conf["RAVEN_FEDHUB_BROKER_ADDRESS"] == ""
    assert "c4raven.net" not in yaml.safe_dump(conf)
    assert not hub_api_configured(conf) and not bridge_configured(conf)


def _effective(file_conf, cert_path):
    config = {k: getattr(DefaultConfig, k) for k in dir(DefaultConfig) if k.isupper()}
    config["RAVEN_FEDHUB_FEDERATE_CERT"] = cert_path
    config["RAVEN_FEDHUB_CLIENT_CERT"] = cert_path
    config.update(file_conf)
    return config


def test_server_with_hub_certs_keeps_the_old_defaults(tmp_path):
    cert = tmp_path / "raven-federate.pem"
    cert.write_text("cert")
    # This box's shape: only the API address was ever written
    file_conf = {"RAVEN_FEDHUB_API_ADDRESS": "https://fed.example:9100/api"}
    changes = legacy_changes(_effective(file_conf, str(cert)), file_conf, environ={})
    assert changes == {
        "RAVEN_FEDHUB_ENABLE": True,
        "RAVEN_FEDHUB_FEDERATE_ENABLE": True,
        "RAVEN_FEDHUB_BROKER_ADDRESS": LEGACY_BROKER_ADDRESS,
    }


def test_server_without_hub_gets_shipped_address_cleared(tmp_path):
    file_conf = {
        "RAVEN_FEDHUB_ENABLE": True,
        "RAVEN_FEDHUB_API_ADDRESS": "https://tak.c4raven.net:9100/api",
        "RAVEN_FEDHUB_BROKER_ADDRESS": "tak.c4raven.net:9102",
    }
    changes = legacy_changes(_effective(file_conf, str(tmp_path / "missing.pem")), file_conf, environ={})
    assert changes == {"RAVEN_FEDHUB_API_ADDRESS": "", "RAVEN_FEDHUB_BROKER_ADDRESS": ""}


def test_own_hub_address_is_never_touched(tmp_path):
    file_conf = {"RAVEN_FEDHUB_API_ADDRESS": "https://hub.example:9100/api", "RAVEN_FEDHUB_BROKER_ADDRESS": "hub.example:9102"}
    assert legacy_changes(_effective(file_conf, str(tmp_path / "missing.pem")), file_conf, environ={}) == {}


def test_environment_setting_is_left_alone(tmp_path):
    cert = tmp_path / "c.pem"
    cert.write_text("c")
    changes = legacy_changes(_effective({}, str(cert)), {}, environ={"RAVEN_FEDHUB_BROKER_ADDRESS": "x:1"})
    assert "RAVEN_FEDHUB_BROKER_ADDRESS" not in changes


def test_pin_is_written_once_and_keeps_other_settings(tmp_path):
    cert = tmp_path / "c.pem"
    cert.write_text("c")
    path = tmp_path / "config.yml"
    path.write_text(yaml.safe_dump({"SECRET_KEY": "s", "RAVEN_FEDHUB_FEDERATE_CERT": str(cert)}))
    config = _effective(yaml.safe_load(path.read_text()), str(cert))
    first = apply_legacy_defaults(config, str(path), persist=True)
    saved = yaml.safe_load(path.read_text())
    assert saved["SECRET_KEY"] == "s"
    assert saved["RAVEN_FEDHUB_BROKER_ADDRESS"] == LEGACY_BROKER_ADDRESS
    assert first and apply_legacy_defaults(config, str(path), persist=True) == {}
    assert (path.stat().st_mode & 0o777) == 0o600


@pytest.fixture
def no_hub(app):
    saved = {k: app.config.get(k) for k in FEDHUB_KEYS}
    app.config.update(
        RAVEN_FEDHUB_ENABLE=False,
        RAVEN_FEDHUB_FEDERATE_ENABLE=False,
        RAVEN_FEDHUB_API_ADDRESS="",
        RAVEN_FEDHUB_BROKER_ADDRESS="",
    )
    fedhub_names.reset()
    yield app
    app.config.update(saved)
    fedhub_names.reset()


@pytest.fixture
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("a network connection was attempted")

    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)


def test_admin_pages_make_no_hub_call_without_a_hub(no_hub, no_network, admin):  # noqa: F811
    overview = admin.get("/api/fedhub/overview")
    assert overview.status_code == 200
    assert "not set up" in overview.json.get("error", "")
    proxied = admin.get("/api/fedhub/connections")
    assert proxied.status_code == 503
    assert proxied.json["error"] == "Federation Hub is not set up on this server"


def test_name_lookup_makes_no_hub_call_without_a_hub(no_hub, no_network):
    with no_hub.app_context():
        request = fedhub_names.request_fn(no_hub.config)
        with pytest.raises(HubNotConfigured):
            request("GET", "/x")
        assert fedhub_names.resolver()("some-provenance-id") is None
