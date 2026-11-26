"""GET /api/tak/overview: TAK Server's status plus a read-only summary of its inputs, security
and filtering settings.

TAK has REST for some of CoreConfig (verified with javap against 5.8-RELEASE69, under /Marti/api):
  GET /inputs                  SubmissionApi, ApiResponse<SortedSet<InputMetric>> ({id, input: Input, numClients, ...})
  GET /security/config         SecurityAuthenticationApi, ApiResponse<SecurityConfigInfo>
  GET /authentication/config   SecurityAuthenticationApi, ApiResponse<AuthenticationConfigInfo>
  GET /retention/policy        RetentionApi, ApiResponse<Map<String, Integer>>
  GET /version, /node/id       VersionApi (plain text)
Nothing for <filter>, web connectors or the auth backends, so those come from CoreConfig.xml under
RAVEN_TAK_HOME when Raven may read it. Raven never writes CoreConfig.
"""

from __future__ import annotations

import datetime
import os
from xml.etree import ElementTree as ET

from flask import current_app

from raven.admin_view import redact_secrets
from raven.extensions import logger
from raven.tak.client import TakApiError, get_client


# --------------------------------------------------------------------------------------------
# CoreConfig.xml (read-only)
# --------------------------------------------------------------------------------------------


def _strip_namespaces(root: ET.Element) -> ET.Element:
    for element in root.iter():
        if isinstance(element.tag, str) and "}" in element.tag:
            element.tag = element.tag.split("}", 1)[1]
    return root


def core_config() -> ET.Element | None:
    """CoreConfig.xml as an element tree (namespaces removed), or None when it can't be read."""
    path = os.path.join(current_app.config.get("RAVEN_TAK_HOME") or "/opt/tak", "CoreConfig.xml")
    try:
        with open(path, "rb") as f:
            return _strip_namespaces(ET.fromstring(f.read()))
    except (OSError, ET.ParseError) as e:
        logger.debug(f"Could not read {path}: {e}")
        return None


def _bool(value) -> bool | None:
    if value is None:
        return None
    return str(value).strip().lower() == "true"


def auth_backends(config: ET.Element | None) -> str | None:
    """"file", "ldap" or "file+ldap" from CoreConfig's <auth>."""
    auth = config.find("auth") if config is not None else None
    if auth is None:
        return None
    kinds = [kind for kind, tag in (("file", "File"), ("ldap", "ldap")) if auth.find(tag) is not None]
    return "+".join(kinds) or None


def _config_inputs(config: ET.Element | None) -> list[dict]:
    network = config.find("network") if config is not None else None
    if network is None:
        return []
    rows = []
    for item in network.findall("input"):
        rows.append(
            {
                "name": item.get("_name") or "",
                "protocol": item.get("protocol") or "",
                "port": int(item.get("port")) if (item.get("port") or "").isdigit() else item.get("port") or "",
                "auth": item.get("auth") or ("x509" if item.get("protocol") in ("tls", "ssl", "quic") else "anonymous"),
            }
        )
    for connector in network.findall("connector"):
        tls = _bool(connector.get("tls")) is not False
        client_auth = _bool(connector.get("clientAuth")) is not False
        port = connector.get("port") or ""
        rows.append(
            {
                "name": connector.get("_name") or "",
                "protocol": "https" if tls else "http",
                "port": int(port) if port.isdigit() else port,
                "auth": "x509" if tls and client_auth else "password",
            }
        )
    return rows


def _config_filtering(config: ET.Element | None) -> dict:
    filters = config.find("filter") if config is not None else None
    if filters is None:
        return {}
    out = {}
    for name in ("thumbnail", "urladd", "flowtag", "streamingbroker", "injectionfilter", "scrubber"):
        element = filters.find(name)
        if element is not None:
            out[name] = _bool(element.get("enable"))
    scrubber = filters.find("scrubber")
    if scrubber is not None and scrubber.get("action"):
        out["scrubber_action"] = scrubber.get("action")
    drop = filters.find("dropfilter")
    if drop is not None:
        out["dropped_types"] = [t.get("type") for t in drop.findall("typefilter") if t.get("type")]
    geo = filters.find("geospatialFilter")
    if geo is not None:
        out["geospatial_boxes"] = len(geo.findall("boundingBox"))
    if filters.find("qos") is not None:
        out["qos"] = True
    return out


def _config_security(config: ET.Element | None) -> dict:
    if config is None:
        return {}
    out = {}
    tls = config.find("security/tls")
    if tls is not None:
        out["tlsVersion"] = tls.get("context")
        out["keystoreFile"] = tls.get("keystoreFile")
        out["truststoreFile"] = tls.get("truststoreFile")
        out["crl"] = tls.find("crl") is not None
    auth = config.find("auth")
    if auth is not None:
        out["x509groups"] = _bool(auth.get("x509groups"))
        out["x509addAnonymous"] = _bool(auth.get("x509addAnonymous"))
        out["defaultAuth"] = auth.get("default")
    signing = config.find("certificateSigning")
    out["enableEnrollment"] = signing is not None
    if signing is not None:
        out["caType"] = signing.get("CA")
    return {k: v for k, v in out.items() if v is not None}


# --------------------------------------------------------------------------------------------
# REST
# --------------------------------------------------------------------------------------------


def _try_data(path: str):
    try:
        return get_client().data("GET", f"/Marti/api{path}")
    except TakApiError as e:
        logger.debug(f"TAK {path}: {e}")
        return None


def _text(path: str) -> str | None:
    try:
        return get_client().get(f"/Marti/api{path}").text.strip() or None
    except TakApiError:
        return None


def _inputs() -> list[dict] | None:
    data = _try_data("/inputs")
    if not isinstance(data, list):
        return None
    rows = []
    for metric in data:
        item = metric.get("input") if isinstance(metric, dict) else None
        if not isinstance(item, dict):
            continue
        rows.append(
            {
                "name": item.get("name") or "",
                "protocol": item.get("protocol") or "",
                "port": item.get("port") or "",
                "auth": str(item.get("auth") or "").lower() or "x509",
                "clients": metric.get("numClients"),
            }
        )
    return rows


# Keys never shown, even blanked (paths to secrets, DB credentials)
_DROP = {"keystorePass", "truststorePass", "signingKeystorePass", "mscaPassword", "mscaTruststorePass",
         "serviceAccountCredential", "ldapsTruststorePass", "mscaUserName"}


def _clean(values: dict) -> dict:
    return redact_secrets({k: v for k, v in values.items() if k not in _DROP})


def security() -> dict:
    data = _try_data("/security/config")
    out = _clean(data) if isinstance(data, dict) else _config_security(core_config())
    auth = _try_data("/authentication/config")
    if isinstance(auth, dict) and auth.get("url"):
        for key in ("url", "style", "userstring", "groupprefix", "adminGroup", "readOnlyGroup", "ldapSecurityType"):
            if auth.get(key) not in (None, ""):
                out[f"ldap_{key}"] = auth[key]
    return out


# --------------------------------------------------------------------------------------------
# Status (shared shape with /api/tak/status)
# --------------------------------------------------------------------------------------------


def _feed_status() -> dict:
    try:
        from raven.tak.feed import read_status
    except ImportError:
        return {"connected": False, "since": None, "error": "feed not installed"}
    try:
        status = read_status() or {}
    except Exception as e:
        return {"connected": False, "since": None, "error": str(e)}
    return {"connected": bool(status.get("connected")), "since": status.get("since"), "error": status.get("error")}


def _cert_expires() -> str | None:
    path = current_app.config.get("RAVEN_TAK_ADMIN_CERT")
    if not path:
        return None
    try:
        from cryptography import x509

        with open(path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        expires = cert.not_valid_after_utc
        return expires.astimezone(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    except Exception:
        return None


def status() -> dict:
    """The /api/tak/status shape. Uses raven.tak.status when that module is there."""
    try:
        from raven.tak.status import status as shared_status  # type: ignore[import-not-found]

        return shared_status()
    except ImportError:
        pass
    version, error = None, None
    try:
        version = get_client().get("/Marti/api/version").text.strip() or None
        connected = True
    except TakApiError as e:
        connected, error = False, str(e)
    return {
        "connected": connected,
        "url": current_app.config.get("RAVEN_TAK_API_URL") or "",
        "version": version,
        "node_id": _text("/node/id") if connected else None,
        "error": error,
        "feed": _feed_status(),
        "admin_cert_expires": _cert_expires(),
        "auth": auth_backends(core_config()),
    }


def overview() -> dict:
    out = dict(status())
    config = core_config()
    if not out.get("connected"):
        return out | {
            "inputs": _config_inputs(config),
            "security": _config_security(config),
            "filtering": _config_filtering(config),
            "retention": {},
            "config_readable": config is not None,
        }
    inputs = _inputs()
    connectors = [row for row in _config_inputs(config) if row["protocol"] in ("https", "http")]
    retention = _try_data("/retention/policy")
    return out | {
        "inputs": (inputs if inputs is not None else [r for r in _config_inputs(config) if r not in connectors])
        + connectors,
        "security": security(),
        "filtering": _config_filtering(config),
        "retention": retention if isinstance(retention, dict) else {},
        "config_readable": config is not None,
    }
