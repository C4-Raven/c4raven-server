"""What the web UI may offer in TAK Server mode (GET /api/features -> tak.capabilities).

A capability missing from the list means Raven can't do that action on this TAK Server, and the
UI hides its controls. Built here only, so every area reports the same way.
"""

from __future__ import annotations

import os
import threading
import time
import xml.etree.ElementTree as ET

from raven.tak import helper_client, tak_mode

# TAK's REST API covers these on every TAK Server 5.x
ALWAYS = (
    "users.create",
    "users.delete",
    "users.password",
    "users.groups",
    "groups.edit",
    "certs.revoke",
    "certs.download",
    "eud.disconnect",
    "missions.edit",
    "datapackages.delete",
    "profiles.edit",
    "video.edit",
    "federation.view",
    "policy.view",
)
# Needs raven-tak-helper (TAK's makeCert.sh as user tak)
HELPER = ("certs.create",)

_VERSION_TTL = 300
_lock = threading.Lock()
_version_cache: dict[str, tuple[float, str | None]] = {}


def capabilities(app) -> list[str]:
    if not tak_mode(app):
        return []
    found = list(ALWAYS)
    if helper_client.available(app):
        found.extend(HELPER)
    disabled = app.config.get("RAVEN_TAK_CAPABILITIES_DISABLED") or []
    if isinstance(disabled, str):
        disabled = [d.strip() for d in disabled.split(",")]
    return [c for c in found if c not in set(disabled)]


def tak_version(app, refresh: bool = False) -> str | None:
    """TAK Server's version (GET /Marti/api/version, else the helper), cached for 5 minutes."""
    key = app.config.get("RAVEN_TAK_API_URL") or ""
    now = time.monotonic()
    with _lock:
        cached = _version_cache.get(key)
        if cached and not refresh and now - cached[0] < _VERSION_TTL:
            return cached[1]
    version = None
    try:
        from raven.tak.client import get_client

        response = get_client(app).get("/Marti/api/version", timeout=5)
        version = clean_version(response.text)
    except Exception:
        version = None
    if not version:
        try:
            version = clean_version(helper_client.call("version", app=app, timeout=10).get("version"))
        except Exception:
            version = None
    with _lock:
        _version_cache[key] = (now, version)
    return version


def clean_version(text) -> str | None:
    """ "TAK Server 5.8-RELEASE-69-HEAD" -> "5.8-RELEASE-69"."""
    if not text:
        return None
    value = str(text).strip().strip('"')
    for prefix in ("TAK Server", "TAKServer"):
        if value.startswith(prefix):
            value = value[len(prefix) :].strip()
    if value.endswith("-HEAD"):
        value = value[: -len("-HEAD")]
    return value or None


def auth_kind(app) -> str | None:
    """ "file", "ldap" or "file+ldap" from TAK's CoreConfig.xml <auth>, None if unreadable."""
    path = os.path.join(app.config.get("RAVEN_TAK_HOME") or "/opt/tak", "CoreConfig.xml")
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError):
        return None
    auth = None
    for element in root.iter():
        if element.tag.rsplit("}", 1)[-1] == "auth":
            auth = element
            break
    if auth is None:
        return "file"
    children = {child.tag.rsplit("}", 1)[-1].lower() for child in auth}
    ldap = "ldap" in children or (auth.get("default") or "").lower() == "ldap"
    file = "file" in children or not ldap
    if ldap and file:
        return "file+ldap"
    return "ldap" if ldap else "file"
