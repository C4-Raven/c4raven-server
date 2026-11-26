"""GET /api/tak/federation: TAK Server's own federation, read-only.

TAK endpoints (FederationApi, mounted under /Marti/api, ROLE_ADMIN, verified with javap against
5.8-RELEASE69):
  GET /federates                 ApiResponse<SortedSet<Federation.Federate>>
  GET /activeconnections         ApiResponse<List<ConnectionInfoSummary>>
  GET /outgoingconnections       ApiResponse<SortedSet<OutgoingConnectionSummary>>
  GET /federatecertificates      ApiResponse<List<CertificateSummary>>
  GET /federatecagroups/{caId}   ApiResponse<List<FederateCAGroupAssociation>> (caId = fingerprint)
"""

from __future__ import annotations

from raven.extensions import logger
from raven.tak.client import TakApiError, get_client
from raven.tak.endpoints import seg

BASE = "/Marti/api"


def _rows(path: str) -> list[dict]:
    data = get_client().data("GET", f"{BASE}{path}")
    return [r for r in data or [] if isinstance(r, dict)]


def _status(value):
    if isinstance(value, dict):
        return value.get("value") or value.get("name")
    return value


def federates() -> list[dict]:
    active = {}
    try:
        for conn in _rows("/activeconnections"):
            active[conn.get("federateId")] = conn
    except TakApiError as e:
        logger.debug(f"TAK active federation connections: {e}")
    rows = []
    for federate in _rows("/federates"):
        conn = active.get(federate.get("id"))
        rows.append(
            {
                "name": federate.get("name"),
                "connected": conn is not None,
                "address": conn.get("remoteAddress") if conn else None,
                "inbound_groups": federate.get("inboundGroup") or [],
                "outbound_groups": federate.get("outboundGroup") or [],
                "max_hops": federate.get("maxHops"),
                "share_alerts": federate.get("shareAlerts"),
                "id": federate.get("id"),
                "notes": federate.get("notes") or "",
            }
        )
    return rows


def outgoing() -> list[dict]:
    rows = []
    for summary in _rows("/outgoingconnections"):
        conn = summary.get("outgoingConnection") if isinstance(summary.get("outgoingConnection"), dict) else summary
        info = summary.get("connectionInfoSummary") if isinstance(summary.get("connectionInfoSummary"), dict) else {}
        rows.append(
            {
                "name": conn.get("displayName"),
                "address": conn.get("address"),
                "port": conn.get("port"),
                "enabled": conn.get("enabled"),
                "status": _status(info.get("connectionStatusValue")),
                "protocol_version": conn.get("protocolVersion"),
                "last_error": info.get("lastError") or "",
                # connectionToken is a secret and never leaves Raven
                "uses_token": bool(conn.get("useToken")),
            }
        )
    return rows


def ca_groups() -> list[dict]:
    rows = []
    for cert in _rows("/federatecertificates"):
        fingerprint = cert.get("fingerPrint") or ""
        base = {"ca": cert.get("subjectDN"), "issuer": cert.get("issuerDN"), "fingerprint": fingerprint}
        try:
            groups = _rows(f"/federatecagroups/{seg(fingerprint)}") if fingerprint else []
        except TakApiError as e:
            logger.debug(f"TAK federate CA groups for {fingerprint}: {e}")
            groups = []
        if not groups:
            rows.append(base | {"group": "", "direction": ""})
        for group in groups:
            rows.append(base | {"group": group.get("group"), "direction": _status(group.get("direction"))})
    return rows


def summary() -> dict:
    return {"federates": federates(), "outgoing": outgoing(), "ca_groups": ca_groups()}
