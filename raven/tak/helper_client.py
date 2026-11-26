"""Talks to raven-tak-helper (raven/tak/helper/raven_tak_helper.py) over its unix socket.

One JSON request line, one JSON reply line per connection. Errors (helper not running, a refused
request, a failed TAK script) raise TakApiError, like the REST client.
"""

from __future__ import annotations

import json
import os
import socket

from flask import current_app, has_app_context

from raven.tak.client import TakApiError

DEFAULT_SOCKET = "/run/raven-tak-helper/helper.sock"
# makeCert.sh runs openssl and keytool several times: give it time
DEFAULT_TIMEOUT = 240
MAX_REPLY = 16 * 1024 * 1024


def socket_path(app=None) -> str:
    if app is None and has_app_context():
        app = current_app
    if app is None:
        return DEFAULT_SOCKET
    return app.config.get("RAVEN_TAK_HELPER_SOCKET") or DEFAULT_SOCKET


def available(app=None) -> bool:
    """The helper's socket exists (it may still be down)."""
    return os.path.exists(socket_path(app))


def call(op: str, app=None, timeout: float | None = None, **kwargs) -> dict:
    """Sends one request and returns the reply without its "ok" key."""
    path = socket_path(app)
    request = json.dumps({"op": op, **kwargs}).encode("utf-8") + b"\n"
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout or DEFAULT_TIMEOUT)
    try:
        try:
            sock.connect(path)
        except OSError as e:
            raise TakApiError(f"raven-tak-helper is not running ({path}: {e.strerror or e})") from e
        sock.sendall(request)
        chunks = []
        size = 0
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
            if b"\n" in chunk or size > MAX_REPLY:
                break
    except socket.timeout as e:
        raise TakApiError(f"raven-tak-helper did not answer {op} in time") from e
    except OSError as e:
        raise TakApiError(f"raven-tak-helper connection failed: {e}") from e
    finally:
        sock.close()

    line = b"".join(chunks).split(b"\n", 1)[0]
    try:
        reply = json.loads(line)
    except ValueError as e:
        raise TakApiError(f"raven-tak-helper sent an unreadable reply to {op}") from e
    if not isinstance(reply, dict):
        raise TakApiError(f"raven-tak-helper sent an unreadable reply to {op}")
    if not reply.get("ok"):
        raise TakApiError(str(reply.get("error") or f"raven-tak-helper refused {op}"))
    reply.pop("ok", None)
    return reply
