"""TAK Server mode: Raven on top of an existing TAK.gov TAK Server.

TAK Server stays the source of truth for EUD users, groups, certificates, missions, data
packages and policy. Raven's own extras (video/mediamtx, Remote Clear, Meshtastic, supporting
documents, TAK.gov link, Federation Hub page, web admin accounts) keep their own data in Raven's
database. See docs/tak-server-mode.md for the full contract.
"""

from flask import current_app, has_app_context


def tak_mode(app=None) -> bool:
    """True when this Raven runs on top of a TAK Server (RAVEN_TAK_SERVER_MODE)."""
    if app is None:
        if not has_app_context():
            return False
        app = current_app
    return bool(app.config.get("RAVEN_TAK_SERVER_MODE", False))
