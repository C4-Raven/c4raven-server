"""TAK Server mode, read-only admin views: GET /api/tak/overview (status, inputs, security,
filtering) and GET /api/tak/federation (TAK's own federation). Both answer 409 outside TAK mode.
See docs/tak-server-mode.md."""

from flask import Blueprint, jsonify
from flask_security import auth_required, roles_required

from raven.admin_view import ADMIN_AREAS, admin_view
from raven.tak import tak_mode
from raven.tak.responses import handle_tak_errors, tak_conflict

tak_content_api = Blueprint("tak_content_api", __name__)

# Read-only admins see these under the "tak_server" admin area (added to raven/admin_view.py
# with the TAK identity work); until that area exists only full administrators get in.
_TAK_AREA = "tak_server"


def _tak_access(f):
    if _TAK_AREA in ADMIN_AREAS:
        return admin_view(_TAK_AREA)(f)
    return roles_required("administrator")(f)


def _not_tak():
    return tak_conflict("Raven is not running on a TAK Server")


@tak_content_api.route("/api/tak/overview")
@auth_required()
@_tak_access
@handle_tak_errors
def tak_overview():
    if not tak_mode():
        return _not_tak()
    from raven.tak import overview

    return jsonify(overview.overview())


@tak_content_api.route("/api/tak/federation")
@auth_required()
@_tak_access
@handle_tak_errors
def tak_federation():
    if not tak_mode():
        return _not_tak()
    from raven.tak import federation

    return jsonify(federation.summary())
