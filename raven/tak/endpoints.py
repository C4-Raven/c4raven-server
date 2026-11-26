"""Small helpers shared by the TAK content adapters: path quoting and where EUDs reach TAK."""

from __future__ import annotations

from urllib.parse import quote, urlparse

from flask import current_app, has_request_context, request


def seg(value) -> str:
    """One URL path segment (mission names may hold spaces, slashes, '#')."""
    return quote(str(value), safe="")


def public_host() -> str:
    """The host EUDs use for TAK: RAVEN_TAK_PUBLIC_HOST, else RAVEN_DOMAIN, else the host the
    browser used for this request."""
    config = current_app.config
    host = config.get("RAVEN_TAK_PUBLIC_HOST") or config.get("RAVEN_DOMAIN")
    if not host and has_request_context():
        host = urlparse(request.url_root).hostname
    return host or "127.0.0.1"


def marti_port() -> int:
    """TAK's HTTPS (Marti) port, from RAVEN_TAK_API_URL."""
    try:
        return urlparse(current_app.config.get("RAVEN_TAK_API_URL") or "").port or 8443
    except ValueError:
        return 8443


def streaming_port() -> int:
    return int(current_app.config.get("RAVEN_TAK_STREAMING_PORT") or 8089)
