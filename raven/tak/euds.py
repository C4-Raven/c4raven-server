"""TAK Server mode: connected EUDs are TAK's subscriptions.

GET /Marti/api/subscriptions/all lists every live connection (SubscriptionInfo: clientUid,
callsign, username, subscriptionUid, ...); DELETE /Marti/api/subscriptions/delete/{subscriptionUid}
drops one (TAK's own Clients page does the same).
"""

from __future__ import annotations

from urllib.parse import quote

from flask import jsonify

from raven.tak import responses
from raven.tak.client import TakApiError, get_client

SUBSCRIPTIONS = "/Marti/api/subscriptions"


def subscriptions(client=None) -> list[dict]:
    client = client or get_client()
    rows = client.data("GET", f"{SUBSCRIPTIONS}/all") or []
    return [row for row in rows if isinstance(row, dict)]


def connected_uids(client=None) -> set[str]:
    return {row["clientUid"] for row in subscriptions(client) if row.get("clientUid")}


def annotate(body: dict) -> dict:
    """Sets last_status/connected on /api/eud results from TAK's live subscriptions."""
    try:
        live = connected_uids()
    except TakApiError:
        return body
    for row in body.get("results") or []:
        if isinstance(row, dict) and row.get("uid"):
            row["connected"] = row["uid"] in live
            row["last_status"] = "Connected" if row["connected"] else "Disconnected"
    return body


def disconnect(uid: str):
    """Drops every TAK connection of the EUD with this uid."""
    client = get_client()
    try:
        matches = [row for row in subscriptions(client) if row.get("clientUid") == uid and row.get("subscriptionUid")]
        if not matches:
            return responses.error("That device is not connected to TAK Server", 404)
        for row in matches:
            client.request("DELETE", f"{SUBSCRIPTIONS}/delete/{quote(str(row['subscriptionUid']), safe='')}")
    except TakApiError as e:
        return responses.tak_failure(e, "disconnect the device")
    return jsonify({"success": True, "disconnected": len(matches)})
