"""Whether this server is connected to a Federation Hub, and the one-time move to "off by default".

Until v2.4.21 every server defaulted to federation on, pointed at one particular hub
(tak.c4raven.net), so a server that never set up a hub still called it (the admin overview, the
federated-name lookups, the bridge). Now the defaults are off with no address, and nothing talks to
a hub unless an address is configured.

Servers that relied on the old defaults keep them: when a hub's client certificates are present
and config.yml lacks a setting, the old value is written into config.yml once. A server with no
hub certificates whose config.yml still carries the old shipped address has it cleared, since it
could never have connected anyway."""

import os

import requests
import yaml

LEGACY_HOST = "tak.c4raven.net"
LEGACY_API_ADDRESS = f"https://{LEGACY_HOST}:9100/api"
LEGACY_BROKER_ADDRESS = f"{LEGACY_HOST}:9102"

# The settings whose defaults changed, with the values servers used to get
LEGACY_DEFAULTS = {
    "RAVEN_FEDHUB_ENABLE": True,
    "RAVEN_FEDHUB_FEDERATE_ENABLE": True,
    "RAVEN_FEDHUB_API_ADDRESS": LEGACY_API_ADDRESS,
    "RAVEN_FEDHUB_BROKER_ADDRESS": LEGACY_BROKER_ADDRESS,
}
_LEGACY_ADDRESSES = {
    "RAVEN_FEDHUB_API_ADDRESS": LEGACY_API_ADDRESS,
    "RAVEN_FEDHUB_BROKER_ADDRESS": LEGACY_BROKER_ADDRESS,
}


class HubNotConfigured(requests.exceptions.ConnectionError):
    """Raised instead of making a request when no Federation Hub is set up here. A ConnectionError,
    so code that copes with an unreachable hub copes with this too, without any network traffic."""


def _text(config, key) -> str:
    return str(config.get(key) or "").strip()


def hub_api_configured(config) -> bool:
    """True when the admin API of a hub may be called: federation on and an API address set."""
    return bool(config.get("RAVEN_FEDHUB_ENABLE")) and bool(_text(config, "RAVEN_FEDHUB_API_ADDRESS"))


def bridge_configured(config) -> bool:
    """True when the bridge should connect: federation and federating on, and a broker address set."""
    return (
        bool(config.get("RAVEN_FEDHUB_ENABLE"))
        and bool(config.get("RAVEN_FEDHUB_FEDERATE_ENABLE"))
        and bool(_text(config, "RAVEN_FEDHUB_BROKER_ADDRESS"))
    )


def _hub_credentials_present(config) -> bool:
    return any(
        os.path.isfile(_text(config, key))
        for key in ("RAVEN_FEDHUB_FEDERATE_CERT", "RAVEN_FEDHUB_CLIENT_CERT")
        if _text(config, key)
    )


def legacy_changes(config, file_conf: dict, environ=os.environ) -> dict:
    """The config.yml keys to set so this server behaves as before the defaults changed.
    ``config`` is the effective config (defaults + config.yml), ``file_conf`` config.yml alone.
    A setting given in the environment is left alone: it overrides both anyway."""
    changes = {}
    present = _hub_credentials_present(config)
    for key, old in LEGACY_DEFAULTS.items():
        if key in environ:
            continue
        if key not in file_conf:
            if present:
                changes[key] = old
        elif not present and key in _LEGACY_ADDRESSES and _text(file_conf, key) == _LEGACY_ADDRESSES[key]:
            changes[key] = ""
    return changes


def apply_legacy_defaults(app_config, config_path, persist: bool, logger=None) -> dict:
    """Applies legacy_changes() to the running config and, with ``persist``, to config.yml
    (only one process should write it: raven). Returns the changes."""
    if not os.path.isfile(config_path):
        return {}
    with open(config_path) as f:
        file_conf = yaml.safe_load(f) or {}
    changes = legacy_changes(app_config, file_conf)
    if not changes:
        return {}
    app_config.update(changes)
    if persist:
        from raven.config_file import write_config_yml

        file_conf.update(changes)
        write_config_yml(config_path, file_conf)
        if logger is not None:
            kept = sorted(k for k, v in changes.items() if v != "")
            cleared = sorted(k for k, v in changes.items() if v == "")
            if kept:
                logger.info(f"config.yml: kept the Federation Hub settings this server relied on: {', '.join(kept)}")
            if cleared:
                logger.info(
                    "config.yml: cleared the shipped Federation Hub address (no hub is set up here): "
                    + ", ".join(cleared)
                )
    return changes
