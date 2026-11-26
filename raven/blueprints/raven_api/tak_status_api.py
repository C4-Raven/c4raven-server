"""TAK Server mode: connection status, TAK certificate download, EUD disconnect, and the 409s for
Raven-only server functions (see docs/tak-server-mode.md, "API additions")."""

from __future__ import annotations

import datetime
import json
import traceback

import bleach
from flask import Blueprint
from flask import current_app as app
from flask import jsonify, request
from flask_babel import gettext
from flask_security import roles_accepted

from raven.admin_view import admin_view
from raven.extensions import logger
from raven.tak import responses, tak_mode
from raven.tak.client import TakApiError, get_client

tak_status_api = Blueprint("tak_status_api", __name__)

# Raven's own CoT server and CA: nothing to do in TAK mode
_RAVEN_ONLY_PREFIXES = ("/api/ssl/", "/api/tcp/")
_RAVEN_ONLY_PATHS = ("/api/ssl", "/api/tcp", "/api/truststore")


@tak_status_api.before_app_request
def refuse_raven_only():
    if not tak_mode():
        return None
    path = request.path.rstrip("/") or "/"
    if path in _RAVEN_ONLY_PATHS or request.path.startswith(_RAVEN_ONLY_PREFIXES):
        return responses.conflict(gettext("TAK Server runs the CoT listeners and the CA on this server"))
    return None


def read_feed_status() -> dict:
    try:
        from raven.tak.feed import read_status
    except ImportError:
        return {"connected": False, "since": None, "error": "feed not installed"}
    try:
        status = read_status() or {}
    except Exception as e:
        return {"connected": False, "since": None, "error": str(e)}
    return {"connected": bool(status.get("connected")), "since": status.get("since"), "error": status.get("error")}


def admin_cert_expiry() -> str | None:
    try:
        from cryptography import x509

        with open(app.config.get("RAVEN_TAK_ADMIN_CERT"), "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        expires = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(
            tzinfo=datetime.timezone.utc
        )
        return expires.isoformat()
    except (OSError, TypeError, ValueError):
        return None


def status() -> dict:
    from raven.tak.capabilities import auth_kind, clean_version, tak_version

    body = {
        "connected": False,
        "url": app.config.get("RAVEN_TAK_API_URL"),
        "version": None,
        "node_id": None,
        "error": None,
        "feed": read_feed_status(),
        "admin_cert_expires": admin_cert_expiry(),
        "auth": auth_kind(app),
    }
    try:
        client = get_client()
        body["version"] = clean_version(client.get("/Marti/api/version").text)
        body["connected"] = True
        try:
            body["node_id"] = client.get("/Marti/api/node/id").text.strip().strip('"') or None
        except TakApiError:
            pass
    except TakApiError as e:
        body["error"] = str(e)
        body["version"] = tak_version(app)
    return body


@tak_status_api.route("/api/tak/status", methods=["GET"])
@admin_view("tak_server")
def get_tak_status():
    if not tak_mode():
        return jsonify({"success": False, "error": gettext("This server is not running on TAK Server"), "tak_mode": False}), 404
    return jsonify(status())


@tak_status_api.route("/api/tak/certificates/<cert_hash>/download", methods=["GET"])
@admin_view("users")
def download_tak_certificate(cert_hash):
    if not tak_mode():
        return jsonify({"success": False, "error": gettext("This server is not running on TAK Server"), "tak_mode": False}), 404
    from raven.tak import certs

    return certs.download(cert_hash)


@tak_status_api.route("/api/eud/disconnect", methods=["POST"])
@roles_accepted("administrator")
def disconnect_eud():
    body = request.get_json(silent=True) or {}
    uid = bleach.clean(str(body.get("uid") or "")).strip()
    if not uid:
        return responses.error(gettext("Please specify the device uid"))
    if tak_mode():
        from raven.tak import euds

        return euds.disconnect(uid)
    return _kick_raven_eud(uid)


def _kick_raven_eud(uid):
    """Raven mode: tell the streaming connection of this EUD to drop (as deactivating a user does)."""
    import pika

    connection = None
    try:
        connection = pika.BlockingConnection(
            pika.ConnectionParameters(
                host=app.config.get("RAVEN_RABBITMQ_SERVER_ADDRESS"),
                credentials=pika.PlainCredentials(
                    app.config.get("RAVEN_RABBITMQ_USERNAME"), app.config.get("RAVEN_RABBITMQ_PASSWORD")
                ),
            )
        )
        channel = connection.channel()
        channel.basic_publish(exchange="dms", routing_key=uid, body=json.dumps({"uid": uid, "kick": True}))
    except BaseException as e:
        logger.error(f"Failed to disconnect {uid}: {e}")
        logger.debug(traceback.format_exc())
        return responses.error(gettext("Could not reach RabbitMQ to disconnect the device"), 503)
    finally:
        if connection is not None:
            try:
                connection.close()
            except BaseException:
                pass
    return jsonify({"success": True, "disconnected": 1})
