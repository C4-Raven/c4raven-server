"""Device profiles on TAK Server, in the shape of Raven's profile sets (/api/device-profiles).

TAK endpoints (ProfileAdminAPI, mounted under /Marti/api, verified with javap against 5.8-RELEASE69):
  GET    /device/profile                       ApiResponse<List<Profile>>
  GET    /device/profile/{name}                ApiResponse<Profile>
  POST   /device/profile/{name}?group=...      create
  PUT    /device/profile/{name}                body: Profile JSON (update, groups included)
  DELETE /device/profile/{id}                  ROLE_ADMIN
  GET    /device/profile/{name}/files          ApiResponse<List<ProfileFile>> (id, profileId, name; data is JsonIgnore)
  PUT    /device/profile/{name}/file?filename= raw body
  GET    /device/profile/{name}/file/{id}      bytes
  DELETE /device/profile/{name}/file/{id}
Profile JSON: id, name, active, applyOnEnrollment, applyOnConnect, type, updated, tool, groups.

TAK profiles carry files only. Raven's settings travel as one ATAK preference file in the
profile, SETTINGS_FILE, which Raven writes and reads back.
"""

from __future__ import annotations

from xml.etree import ElementTree as ET

from flask import Response, jsonify, request

from raven.tak.client import get_client
from raven.tak.endpoints import seg
from raven.tak.missions import _error, _user, iso
from raven.tak.responses import TakUnsupported

BASE = "/Marti/api/device/profile"
SETTINGS_FILE = "raven-settings.pref"
ALL_GROUPS = "APPLY_TO_ALL_GROUPS"
_EVERYONE = {ALL_GROUPS, "__ANON__"}


def _list(data) -> list[dict]:
    if isinstance(data, dict):
        data = [data]
    return [d for d in data or [] if isinstance(d, dict)]


def list_profiles() -> list[dict]:
    return _list(get_client().data("GET", BASE))


def profile_by_id(profile_id: int) -> dict | None:
    for profile in list_profiles():
        if str(profile.get("id")) == str(profile_id):
            return profile
    return None


def files(name: str) -> list[dict]:
    return _list(get_client().data("GET", f"{BASE}/{seg(name)}/files"))


def file_content(name: str, file_id) -> bytes:
    return get_client().get(f"{BASE}/{seg(name)}/file/{seg(file_id)}").content


def add_file(name: str, filename: str, data: bytes) -> dict | None:
    result = get_client().data(
        "PUT",
        f"{BASE}/{seg(name)}/file",
        params={"filename": filename},
        content=data,
        headers={"Content-Type": "application/octet-stream"},
    )
    return result if isinstance(result, dict) else None


def delete_file(name: str, file_id) -> None:
    get_client().delete(f"{BASE}/{seg(name)}/file/{seg(file_id)}")


def create(name: str, groups: list[str]) -> None:
    get_client().post(f"{BASE}/{seg(name)}", params=[("group", g) for g in groups] or None)


def update(name: str, body: dict) -> None:
    get_client().put(f"{BASE}/{seg(name)}", json=body)


def delete(profile_id) -> None:
    get_client().delete(f"{BASE}/{seg(profile_id)}")


# --------------------------------------------------------------------------------------------
# Settings <-> preference file
# --------------------------------------------------------------------------------------------


def settings_to_pref(settings: list[dict]) -> bytes:
    from raven.blueprints.raven_api.device_profile_tools_api import build_pref_xml

    return build_pref_xml(settings)


def pref_to_settings(data: bytes) -> list[dict]:
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return []
    return [
        {"key": e.get("key"), "value": e.text or "", "value_class": e.get("class")}
        for e in root.iter("entry")
        if e.get("key")
    ]


# --------------------------------------------------------------------------------------------
# Raven shapes
# --------------------------------------------------------------------------------------------


def _groups(profile: dict) -> list[str]:
    return [str(g) for g in profile.get("groups") or []]


def to_raven(profile: dict, with_files: bool = True) -> dict:
    """One TAK profile in the shape of raven.device_profiles.profile_to_dict()."""
    name = profile.get("name") or ""
    groups = _groups(profile)
    file_rows, settings = [], []
    if with_files and name:
        for f in files(name):
            if f.get("name") == SETTINGS_FILE:
                settings = pref_to_settings(file_content(name, f.get("id")))
                continue
            file_rows.append(
                {
                    "id": f.get("id"),
                    "filename": f.get("name"),
                    "zip_path": f.get("name"),
                    "size": None,
                    "sha256": None,
                    "content_type": None,
                    "uploaded_by": None,
                    "created_at": None,
                }
            )
    return {
        "id": profile.get("id"),
        "name": name,
        "description": "",
        "enabled": bool(profile.get("active")),
        "apply_on_enrollment": bool(profile.get("applyOnEnrollment")),
        "apply_on_connection": bool(profile.get("applyOnConnect")),
        "target_everyone": not groups or bool(set(groups) & _EVERYONE),
        "tool": profile.get("tool") or None,
        "targets": [{"kind": "group", "value": g, "label": g} for g in groups if g not in _EVERYONE],
        "settings": settings,
        "files": file_rows,
        "created_at": None,
        "updated_at": iso(profile.get("updated")),
        "source": "tak",
    }


def _clean_input(data) -> dict:
    """Raven's ProfileInput, checked for what a TAK profile can hold."""
    from raven.device_profiles import ProfileValidationError, validate_setting, validate_tool

    if not isinstance(data, dict):
        raise ProfileValidationError("Expected a JSON object")
    name = data.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ProfileValidationError("Name is required")
    groups = []
    for target in data.get("targets") or []:
        if not isinstance(target, dict) or not isinstance(target.get("value"), str):
            raise ProfileValidationError("Each target must be an object with kind and value")
        if target.get("kind") != "group":
            raise TakUnsupported("TAK Server device profiles go to groups; users and devices can't be targeted")
        groups.append(target["value"].strip())
    everyone = bool(data.get("target_everyone"))
    if not groups and not everyone:
        raise ProfileValidationError("Choose who gets this profile: everyone, or at least one group")
    settings = [validate_setting(s) for s in data.get("settings") or []]
    return {
        "name": name.strip(),
        "enabled": bool(data.get("enabled", True)),
        "apply_on_enrollment": bool(data.get("apply_on_enrollment", True)),
        "apply_on_connection": bool(data.get("apply_on_connection", False)),
        "tool": validate_tool(data.get("tool")),
        "groups": [ALL_GROUPS] if everyone else list(dict.fromkeys(groups)),
        "settings": settings,
    }


def _save(cleaned: dict, profile: dict) -> None:
    name = cleaned["name"]
    body = dict(profile)
    body.update(
        name=name,
        active=cleaned["enabled"],
        applyOnEnrollment=cleaned["apply_on_enrollment"],
        applyOnConnect=cleaned["apply_on_connection"],
        tool=cleaned["tool"],
        groups=cleaned["groups"],
    )
    update(name, body)

    existing = [f for f in files(name) if f.get("name") == SETTINGS_FILE]
    for f in existing:
        delete_file(name, f.get("id"))
    if cleaned["settings"]:
        add_file(name, SETTINGS_FILE, settings_to_pref(cleaned["settings"]))


def _find_by_name(name: str) -> dict | None:
    for profile in list_profiles():
        if (profile.get("name") or "").lower() == name.lower():
            return profile
    return None


# --------------------------------------------------------------------------------------------
# Raven API handlers (called from raven/blueprints/raven_api/device_profile_api.py in TAK mode)
# --------------------------------------------------------------------------------------------


def _audit(action, details):
    from raven.audit import record_audit_event

    record_audit_event("device_profiles", action, actor=getattr(_user(), "username", None), details=details)


def _not_found():
    return _error("Profile not found", 404)


def api_list():
    profiles = sorted(list_profiles(), key=lambda p: (p.get("name") or "").lower())
    return jsonify([to_raven(p) for p in profiles])


def api_create():
    from raven.device_profiles import ProfileValidationError

    try:
        cleaned = _clean_input(request.get_json(silent=True))
    except ProfileValidationError as e:
        return _error(str(e), 400)
    if _find_by_name(cleaned["name"]) is not None:
        return _error("A profile with that name already exists", 400)
    create(cleaned["name"], cleaned["groups"])
    profile = _find_by_name(cleaned["name"]) or {"name": cleaned["name"]}
    _save(cleaned, profile)
    profile = _find_by_name(cleaned["name"]) or profile
    _audit("profile_created", f"Profile: {cleaned['name']} (TAK Server)")
    return jsonify({"success": True, "profile": to_raven(profile)})


def api_update(profile_id: int):
    from raven.device_profiles import ProfileValidationError

    profile = profile_by_id(profile_id)
    if profile is None:
        return _not_found()
    try:
        cleaned = _clean_input(request.get_json(silent=True))
    except ProfileValidationError as e:
        return _error(str(e), 400)
    if cleaned["name"] != profile.get("name"):
        raise TakUnsupported("TAK Server can't rename a device profile")
    _save(cleaned, profile)
    _audit("profile_updated", f"Profile: {cleaned['name']} (TAK Server)")
    return jsonify({"success": True, "profile": to_raven(profile_by_id(profile_id) or profile)})


def api_delete(profile_id: int):
    profile = profile_by_id(profile_id)
    if profile is None:
        return _not_found()
    delete(profile.get("id"))
    _audit("profile_deleted", f"Profile: {profile.get('name')} (TAK Server)")
    return jsonify({"success": True})


def api_duplicate(profile_id: int):
    source = profile_by_id(profile_id)
    if source is None:
        return _not_found()
    base = f"{source.get('name')} (copy)"
    names = {(p.get("name") or "").lower() for p in list_profiles()}
    name, n = base, 2
    while name.lower() in names:
        name = f"{source.get('name')} (copy {n})"
        n += 1
    groups = _groups(source) or [ALL_GROUPS]
    create(name, groups)
    copy = _find_by_name(name) or {"name": name}
    body = dict(source)
    body.pop("id", None)
    body.update(name=name, groups=groups)
    update(name, body)
    for f in files(source.get("name")):
        add_file(name, f.get("name"), file_content(source.get("name"), f.get("id")))
    copy = _find_by_name(name) or copy
    _audit("profile_duplicated", f"Profile: {name} (TAK Server) · Copied from: {source.get('name')}")
    return jsonify({"success": True, "profile": to_raven(copy)})


def api_upload_files(profile_id: int):
    from raven.device_profiles import ProfileValidationError, safe_file_name

    profile = profile_by_id(profile_id)
    if profile is None:
        return _not_found()
    uploads = [f for f in request.files.getlist("file") if f and f.filename]
    if not uploads:
        return _error("Choose a file to upload", 400)
    name = profile.get("name")
    added = []
    try:
        for upload in uploads:
            filename = safe_file_name(upload.filename)
            if filename == SETTINGS_FILE:
                raise ProfileValidationError(f"{SETTINGS_FILE} holds the profile's settings; pick another name")
            for f in files(name):
                if f.get("name") == filename:
                    delete_file(name, f.get("id"))
            added.append(add_file(name, filename, upload.read()) or {"name": filename})
    except ProfileValidationError as e:
        return _error(str(e), 400)
    _audit("profile_file_added", f"Profile: {name} (TAK Server) · Uploaded: {', '.join(a.get('name') or '' for a in added)}")
    raven = to_raven(profile)
    names = {a.get("name") for a in added}
    return jsonify({"success": True, "files": [f for f in raven["files"] if f["filename"] in names], "profile": raven})


def _profile_file(profile_id: int, file_id: int):
    profile = profile_by_id(profile_id)
    if profile is None:
        return None, None
    for f in files(profile.get("name")):
        if str(f.get("id")) == str(file_id) and f.get("name") != SETTINGS_FILE:
            return profile, f
    return profile, None


def api_download_file(profile_id: int, file_id: int):
    profile, f = _profile_file(profile_id, file_id)
    if f is None:
        return _error("File not found", 404)
    return Response(
        file_content(profile.get("name"), f.get("id")),
        mimetype="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{f.get("name")}"'},
    )


def api_delete_file(profile_id: int, file_id: int):
    profile, f = _profile_file(profile_id, file_id)
    if f is None:
        return _error("File not found", 404)
    delete_file(profile.get("name"), f.get("id"))
    _audit("profile_file_removed", f"Profile: {profile.get('name')} (TAK Server) · Removed: {f.get('name')}")
    return jsonify({"success": True, "profile": to_raven(profile)})


def api_export(profile_id: int):
    from raven.blueprints.raven_api.device_profile_tools_api import build_pref_xml, safe_filename

    profile = profile_by_id(profile_id)
    if profile is None:
        return _not_found()
    data = to_raven(profile)
    return Response(
        build_pref_xml(data["settings"]),
        mimetype="application/xml",
        headers={"Content-Disposition": f'attachment; filename="{safe_filename(data["name"])}"'},
    )

