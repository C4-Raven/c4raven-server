"""Turning TAK adapter results and errors into the Raven API's usual JSON answers.

TakApiError never reaches Flask as a 500: unreachable TAK or a 5xx from it answers 502, a 404
stays 404, 401/403 answer 403, other 4xx keep their status. Something TAK can't do answers 409
with "tak_mode": true (see docs/tak-server-mode.md).
"""

from __future__ import annotations

import functools

from flask import jsonify, request

from raven.extensions import logger
from raven.tak.client import TakApiError


class TakUnsupported(Exception):
    """A request TAK Server can't represent; answered with 409."""


def tak_conflict(message: str):
    return jsonify({"success": False, "error": message, "tak_mode": True}), 409


def tak_error(e: TakApiError):
    if e.status is None or e.status >= 500:
        status = 502
        message = "TAK Server is unreachable or failed" if e.status is None else "TAK Server failed"
    elif e.status == 404:
        status, message = 404, "Not found on TAK Server"
    elif e.status in (401, 403):
        status, message = 403, "TAK Server refused the request"
    else:
        status, message = e.status, "TAK Server rejected the request"
    logger.warning(f"{message}: {e}")
    body = {"success": False, "error": message, "tak_mode": True, "tak_status": e.status}
    return jsonify(body), status


def handle_tak_errors(f):
    """Answers TakApiError and TakUnsupported from the view as clean JSON."""

    @functools.wraps(f)
    def wrapped(*args, **kwargs):
        try:
            return f(*args, **kwargs)
        except TakUnsupported as e:
            return tak_conflict(str(e))
        except TakApiError as e:
            return tak_error(e)

    return wrapped


def _camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(part.title() for part in rest)


def _sort_key(item: dict, key: str):
    value = item.get(key)
    if value is None and "_" in key:
        value = item.get(_camel(key))
    if isinstance(value, dict):
        value = value.get("callsign") or value.get("type") or value.get("name")
    if isinstance(value, str):
        return (0, value.lower())
    if isinstance(value, bool):
        return (0, int(value))
    if isinstance(value, (int, float)):
        return (0, value)
    return (1, "")


def paginate_items(items: list[dict]):
    """A Python list as the standard listing JSON (like api.paginate), sorted by the request's
    sort_by/sort_direction when the items have that key."""
    try:
        page = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 10))
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid page or per_page number"}), 400
    page = max(page, 1)
    per_page = max(per_page, 1)

    sort_by = request.args.get("sort_by")
    if sort_by:
        reverse = request.args.get("sort_direction") == "desc"
        items = sorted(items, key=lambda item: _sort_key(item, sort_by), reverse=reverse)

    total = len(items)
    start = (page - 1) * per_page
    return jsonify(
        {
            "results": items[start : start + per_page],
            "total_pages": (total + per_page - 1) // per_page,
            "current_page": page,
            "per_page": per_page,
            "total": total,
        }
    )


def filter_exact(items: list[dict], fields: dict[str, str]) -> list[dict]:
    """Exact-match filters from the query string, like api.search: {query arg: item key}."""
    for arg, key in fields.items():
        value = request.args.get(arg)
        if value:
            items = [item for item in items if str(item.get(key) or "") == value]
    return items


# Used by the identity adapters (users, groups, certs, euds)
def conflict(message: str):
    """An action TAK Server mode can't do (see docs/tak-server-mode.md)."""
    return jsonify({"success": False, "error": message, "tak_mode": True}), 409


def error(message: str, status: int = 400):
    return jsonify({"success": False, "error": message}), status


def tak_failure(e: TakApiError, what: str):
    """TAK refused or could not be reached: 502, with TAK's status when it answered."""
    logger.error(f"TAK Server: failed to {what}: {e} {e.body[:300] if e.body else ''}".rstrip())
    body = {"success": False, "error": f"TAK Server: failed to {what}: {e}", "tak_mode": True}
    if e.status is not None:
        body["tak_status"] = e.status
    return jsonify(body), 502
