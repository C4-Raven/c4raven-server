"""Data packages on TAK Server, in the shapes the Raven API already answers with.

TAK endpoints (verified with javap against 5.8-RELEASE69):
  GET    /Marti/api/sync/search?keyword=missionpackage   MissionApi.searchSync, ApiResponse<Set<Resource>>
  POST   /Marti/sync/missionupload?hash=&filename=&creatorUid=   MissionPackageUploadServlet,
         multipart part "assetfile"; answers the package's /Marti/sync/content URL
  GET    /Marti/api/files/{hash}                         FileManagerApi.getFile
  DELETE /Marti/api/files/{hash}                         FileManagerApi.deleteFile
Resource JSON keys: id, filename, keywords, mimeType, name, submissionTime, submitter, uid, hash,
size, creatorUid, tool, expiration, groups.
"""

from __future__ import annotations

import hashlib
import os

from flask import Response, jsonify, request
from werkzeug.utils import secure_filename

from raven.tak.client import TakApiError, get_client
from raven.tak.endpoints import seg
from raven.tak.missions import _callsigns, _error, _is_admin, _own_eud_uids, _user, iso
from raven.tak.responses import paginate_items, tak_conflict

SEARCH = "/Marti/api/sync/search"
UPLOAD = "/Marti/sync/missionupload"
FILES = "/Marti/api/files"

# Groups that mean "everyone" on TAK Server
_OPEN_GROUPS = {"__ANON__"}


def _as_list(data) -> list:
    if isinstance(data, dict):
        # The legacy servlet's {"resultCount", "results"} shape
        data = data.get("results", [])
    if not isinstance(data, list):
        return []
    return [r for r in data if isinstance(r, dict)]


def list_packages() -> list[dict]:
    return _as_list(get_client().data("GET", SEARCH, params={"keyword": "missionpackage"}))


def find_package(file_hash: str) -> dict | None:
    for resource in _as_list(get_client().data("GET", SEARCH, params={"hash": file_hash})):
        if resource.get("hash") == file_hash:
            return resource
    return None


def upload(data: bytes, filename: str, creator_uid: str = "") -> str:
    file_hash = hashlib.sha256(data).hexdigest()
    params = {"hash": file_hash, "filename": filename, "creatorUid": creator_uid}
    get_client().post(
        UPLOAD, params=params, files={"assetfile": (filename, data, "application/x-zip-compressed")}
    )
    return file_hash


def download(file_hash: str) -> bytes:
    return get_client().get(f"{FILES}/{seg(file_hash)}").content


def delete(file_hash: str) -> None:
    get_client().delete(f"{FILES}/{seg(file_hash)}")


# --------------------------------------------------------------------------------------------
# Raven shapes and visibility
# --------------------------------------------------------------------------------------------


def _groups(resource: dict) -> list[str]:
    groups = resource.get("groups") or []
    if isinstance(groups, str):
        groups = [g for g in groups.split(",") if g]
    return [str(g) for g in groups]


def to_raven(resource: dict, callsigns: dict | None = None) -> dict:
    """One TAK resource in the shape of Raven's DataPackage.to_json()."""
    creator = resource.get("creatorUid") or resource.get("uid") or None
    callsigns = callsigns or {}
    keywords = resource.get("keywords") or []
    return {
        "filename": resource.get("filename") or resource.get("name"),
        "hash": resource.get("hash"),
        "creator_uid": creator,
        "submission_time": iso(resource.get("submissionTime")),
        "submission_user": resource.get("submitter"),
        "keywords": ",".join(keywords) if isinstance(keywords, list) else keywords,
        "mime_type": resource.get("mimeType"),
        "size": resource.get("size"),
        "tool": resource.get("tool"),
        "expiration": resource.get("expiration"),
        # TAK delivers packages on enrollment/connection through device profiles instead
        "install_on_enrollment": False,
        "install_on_connection": False,
        "eud": {"uid": creator, "callsign": callsigns[creator]} if creator in callsigns else None,
        "private": False,
        "groups": [g for g in _groups(resource) if g not in _OPEN_GROUPS],
        "source": "tak",
    }


def can_see(resource: dict, own_uids: set | None = None) -> bool:
    """Admins see every package TAK lists for Raven's admin certificate. Others see packages open
    to everyone (no groups, or __ANON__), and ones they or their devices sent."""
    if _is_admin():
        return True
    groups = set(_groups(resource))
    if not groups or groups & _OPEN_GROUPS:
        return True
    user = _user()
    if resource.get("submitter") and resource.get("submitter") == getattr(user, "username", None):
        return True
    own_uids = _own_eud_uids() if own_uids is None else own_uids
    return (resource.get("creatorUid") or resource.get("uid")) in own_uids


# --------------------------------------------------------------------------------------------
# Raven API handlers (called from raven/blueprints/raven_api/data_package_api.py in TAK mode)
# --------------------------------------------------------------------------------------------

_FILTERS = {"filename": "filename", "hash": "hash", "creator_uid": "creator_uid", "mime_type": "mime_type",
            "tool": "tool", "keywords": "keywords", "size": "size"}


def api_list():
    resources = list_packages()
    own_uids = None if _is_admin() else _own_eud_uids()
    resources = [r for r in resources if can_see(r, own_uids)]
    callsigns = _callsigns(r.get("creatorUid") or r.get("uid") for r in resources)
    rows = [to_raven(r, callsigns) for r in resources]
    for arg, key in _FILTERS.items():
        value = request.args.get(arg)
        if value:
            rows = [row for row in rows if str(row.get(key) or "") == value]
    return paginate_items(rows)


def api_upload():
    from raven.blueprints.marti_api.data_package_marti_api import _allowed_extensions, wrap_in_data_package

    uploaded = next(iter(request.files.values()), None)
    if uploaded is None:
        return _error("A file is required", 400)
    filename = uploaded.filename or ""
    extension = filename.rsplit(".", 1)[1].lower() if "." in filename else ""
    if not extension and "zip" in (uploaded.mimetype or ""):
        extension = "zip"
    if extension not in _allowed_extensions():
        return _error(f"Invalid file extension: {extension}", 400)

    data = uploaded.read()
    stem = os.path.splitext(secure_filename(filename))[0] or "package"
    if extension != "zip":
        data = wrap_in_data_package(data, filename)
    file_hash = upload(data, f"{stem}.zip", request.form.get("creatorUid") or "")
    return jsonify({"success": True, "hash": file_hash, "source": "tak"})


def api_download(file_hash: str):
    resource = find_package(file_hash)
    if resource is None or not can_see(resource):
        return _error(f"Data package with hash '{file_hash}' not found", 404)
    filename = secure_filename(resource.get("filename") or resource.get("name") or "") or f"{file_hash}.zip"
    return Response(
        download(file_hash),
        mimetype=resource.get("mimeType") or "application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def api_delete(file_hash: str):
    resource = find_package(file_hash)
    if resource is None:
        return _error("Invalid/unknown hash", 400)
    user = _user()
    own = resource.get("submitter") == getattr(user, "username", None) or (
        (resource.get("creatorUid") or resource.get("uid")) in _own_eud_uids()
    )
    if not (own or _is_admin()):
        return _error("You can only delete your own data packages", 403)
    try:
        delete(file_hash)
    except TakApiError as e:
        if e.status == 404:
            return _error("Invalid/unknown hash", 400)
        raise
    return jsonify({"success": True})


def api_unsupported(what: str):
    return tak_conflict(f"TAK Server manages {what}; change it in TAK Server")
