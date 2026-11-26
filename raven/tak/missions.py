"""Missions (Data Sync) on TAK Server, in the shapes the Raven API already answers with.

TAK endpoints (MissionApi, mounted under /Marti/api, verified with javap against 5.8-RELEASE69):
  GET    /missions?passwordProtected=true&defaultRole=true          list (ApiResponse<List<Mission>>)
  GET    /missions/{name}?changes=&logs=                             one (ApiResponse<Set<Mission>>)
  PUT    /missions/{name}?creatorUid&group*&description&tool&defaultRole&inviteOnly&allowGroupChange...
  PUT    /missions/{name}/password?password=&creatorUid=             MISSION_SET_PASSWORD
  DELETE /missions/{name}/password?creatorUid=
  PUT    /missions/{name}/keywords                                   body: JSON list of strings
  DELETE /missions/{name}?creatorUid=&deepDelete=false               MISSION_WRITE
  PUT    /missions/{name}/invite/{type}/{invitee}?creatorUid=&role=  type: clientUid|callsign|userName|group|team
  GET    /missions/{name}/subscriptions/roles                        ApiResponse<List<MissionSubscription>>
  GET    /missions/{name}/layers                                     ApiResponse<List<MissionLayer>>
  GET    /missions/{name}/archive                                    zip bytes
  GET    /missions/{name}/kml?download=true                          KML text
"""

from __future__ import annotations

import datetime

from raven.tak.client import TakApiError, get_client
from raven.tak.endpoints import marti_port, public_host, seg, streaming_port

BASE = "/Marti/api/missions"

OWNER = "MISSION_OWNER"
SUBSCRIBER = "MISSION_SUBSCRIBER"
READ_ONLY = "MISSION_READONLY_SUBSCRIBER"
# Raven's UI and DB call the read-only role MISSION_READ_ONLY
_ROLE_ALIASES = {"MISSION_READ_ONLY": READ_ONLY, READ_ONLY: READ_ONLY, OWNER: OWNER, SUBSCRIBER: SUBSCRIBER}

_TEXT_KEYS = ("description", "chatRoom", "baseLayer", "bbox", "path", "classification")


def tak_role(value) -> str | None:
    if not value:
        return None
    return _ROLE_ALIASES.get(str(value).upper())


def iso(value) -> str | None:
    """TAK dates come as ISO strings or epoch milliseconds."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return (
            datetime.datetime.fromtimestamp(value / 1000, datetime.timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )
    return str(value)


def _as_list(data) -> list:
    if data is None:
        return []
    if isinstance(data, list):
        return data
    return [data]


# --------------------------------------------------------------------------------------------
# Reads
# --------------------------------------------------------------------------------------------


def list_missions() -> list[dict]:
    return _as_list(get_client().data("GET", BASE, params={"passwordProtected": "true", "defaultRole": "true"}))


def get_mission(name: str, changes: bool = False, logs: bool = False) -> dict:
    params = {"changes": str(changes).lower(), "logs": str(logs).lower()}
    missions = _as_list(get_client().data("GET", f"{BASE}/{seg(name)}", params=params))
    if not missions:
        raise TakApiError(f"Mission {name} not found", status=404)
    return missions[0]


def find_mission(name: str) -> dict | None:
    try:
        return get_mission(name)
    except TakApiError as e:
        if e.status == 404:
            return None
        raise


def subscriptions(name: str) -> list[dict]:
    return _as_list(get_client().data("GET", f"{BASE}/{seg(name)}/subscriptions/roles"))


def layers(name: str) -> list[dict]:
    return _as_list(get_client().data("GET", f"{BASE}/{seg(name)}/layers"))


def archive(name: str) -> bytes:
    return get_client().get(f"{BASE}/{seg(name)}/archive").content


def kml(name: str) -> bytes:
    return get_client().get(f"{BASE}/{seg(name)}/kml", params={"download": "true"}).content


# --------------------------------------------------------------------------------------------
# Writes
# --------------------------------------------------------------------------------------------


def put_mission(
    name: str,
    creator_uid: str,
    groups: list[str] | None = None,
    description: str | None = None,
    tool: str | None = None,
    default_role: str | None = None,
    invite_only: bool | None = None,
    extra: dict | None = None,
) -> dict | None:
    """Creates the mission, or updates it when it exists (allowGroupChange lets groups change)."""
    params: list[tuple[str, str]] = [("creatorUid", creator_uid or "")]
    for group in groups or []:
        params.append(("group", group))
    if description is not None:
        params.append(("description", description))
    if tool:
        params.append(("tool", tool))
    if default_role:
        params.append(("defaultRole", default_role))
    if invite_only is not None:
        params.append(("inviteOnly", str(bool(invite_only)).lower()))
    for key, value in (extra or {}).items():
        if value is not None:
            params.append((key, str(value)))
    params.append(("allowGroupChange", "true" if groups else "false"))
    missions = _as_list(get_client().data("PUT", f"{BASE}/{seg(name)}", params=params))
    return missions[0] if missions else None


def set_password(name: str, password: str, creator_uid: str = "") -> None:
    get_client().put(
        f"{BASE}/{seg(name)}/password", params={"password": password, "creatorUid": creator_uid or ""}
    )


def remove_password(name: str, creator_uid: str = "") -> None:
    get_client().delete(f"{BASE}/{seg(name)}/password", params={"creatorUid": creator_uid or ""})


def set_keywords(name: str, keywords: list[str], creator_uid: str = "") -> None:
    get_client().put(
        f"{BASE}/{seg(name)}/keywords", params={"creatorUid": creator_uid or ""}, json=list(keywords)
    )


def delete_mission(name: str, creator_uid: str = "") -> None:
    get_client().delete(f"{BASE}/{seg(name)}", params={"creatorUid": creator_uid or "", "deepDelete": "false"})


def invite(name: str, client_uid: str, creator_uid: str, role: str | None = None) -> None:
    params = {"creatorUid": creator_uid or ""}
    if role:
        params["role"] = role
    get_client().put(f"{BASE}/{seg(name)}/invite/clientUid/{seg(client_uid)}", params=params)


# --------------------------------------------------------------------------------------------
# Raven shapes
# --------------------------------------------------------------------------------------------


def _default_role(mission: dict) -> dict:
    role = mission.get("defaultRole")
    if isinstance(role, dict) and role.get("type"):
        return {"type": role.get("type"), "permissions": role.get("permissions") or []}
    return {"type": SUBSCRIBER, "permissions": ["MISSION_READ", "MISSION_WRITE"]}


def qr_code(name: str) -> str:
    """The connection string ATAK's mission QR scanner reads, pointing at TAK."""
    host = public_host()
    return f"{host}:{streaming_port()}:ssl,{host}-{marti_port()}-ssl-{name},{name}"


def _callsigns(uids) -> dict:
    """Callsigns Raven's CoT cache knows for these EUD uids."""
    uids = {u for u in uids if u}
    if not uids:
        return {}
    from raven.extensions import db
    from raven.models.EUD import EUD

    rows = db.session.query(EUD.uid, EUD.callsign).filter(EUD.uid.in_(uids)).all()
    return {uid: callsign for uid, callsign in rows}


def _content(add: dict) -> dict:
    data = add.get("data") if isinstance(add, dict) else None
    data = data if isinstance(data, dict) else {}
    out = {
        "uid": data.get("uid"),
        "name": data.get("name") or data.get("filename"),
        "filename": data.get("filename"),
        "hash": data.get("hash"),
        "mimeType": data.get("mimeType"),
        "size": data.get("size"),
        "submitter": data.get("submitter"),
        "submissionTime": iso(data.get("submissionTime")),
        "creatorUid": data.get("creatorUid") or add.get("creatorUid"),
        "keywords": data.get("keywords") or [],
    }
    return out


def _uid_entry(add) -> dict:
    if isinstance(add, str):
        return {"data": add}
    out = {"data": add.get("data"), "timestamp": iso(add.get("timestamp")), "creatorUid": add.get("creatorUid")}
    if isinstance(add.get("details"), dict):
        out["details"] = add["details"]
    return out


def to_raven(mission: dict, callsigns: dict | None = None) -> dict:
    """One TAK mission in the shape of Raven's Mission.to_json()."""
    name = mission.get("name") or ""
    creator = mission.get("creatorUid") or ""
    if callsigns is None:
        callsigns = _callsigns([creator])
    out = {"name": name}
    for key in _TEXT_KEYS:
        out[key] = mission.get(key) or ""
    expiration = mission.get("expiration")
    out.update(
        tool=mission.get("tool") or "public",
        defaultRole=_default_role(mission),
        keywords=list(mission.get("keywords") or []),
        creatorUid=creator,
        createTime=iso(mission.get("createTime")),
        lastEdited=iso(mission.get("lastEdited")),
        externalData=mission.get("externalData") or [],
        feeds=mission.get("feeds") or [],
        mapLayers=mission.get("mapLayers") or [],
        inviteOnly=bool(mission.get("inviteOnly")),
        expiration=-1 if expiration is None else expiration,
        guid=mission.get("guid") or "",
        uids=[_uid_entry(u) for u in mission.get("uids") or []],
        contents=[{"data": _content(c), "timestamp": iso(c.get("timestamp")), "creatorUid": c.get("creatorUid")}
                  for c in mission.get("contents") or [] if isinstance(c, dict)],
        passwordProtected=bool(mission.get("passwordProtected")),
        missionChanges=mission.get("missionChanges") or [],
        qr_code=qr_code(name),
        owner={"uid": creator, "callsign": callsigns.get(creator)} if creator else None,
        groups=[{"id": g, "name": g} for g in mission.get("groups") or []],
        source="tak",
    )
    return out


def _item(add) -> dict:
    entry = _uid_entry(add)
    details = entry.get("details") or {}
    location = details.get("location") if isinstance(details.get("location"), dict) else {}
    return {
        "uid": entry.get("data"),
        "type": details.get("type"),
        "callsign": details.get("callsign"),
        "latitude": location.get("lat"),
        "longitude": location.get("lon"),
        "timestamp": entry.get("timestamp"),
        "stale": None,
        "sender_uid": entry.get("creatorUid"),
    }


def _subscriber(sub: dict) -> dict:
    role = sub.get("role") if isinstance(sub.get("role"), dict) else {}
    return {
        "clientUid": sub.get("clientUid"),
        "username": sub.get("username"),
        "createTime": iso(sub.get("createTime")),
        "role": {"type": role.get("type") or READ_ONLY, "permissions": role.get("permissions") or []},
    }


def _layer(layer: dict) -> dict:
    return {
        "uid": layer.get("uid"),
        "name": layer.get("name"),
        "type": layer.get("type"),
        "parentUid": layer.get("parentUid"),
        "creatorUid": layer.get("creatorUid"),
        "createTime": iso(layer.get("createTime")),
        "children": [_layer(c) for c in layer.get("children") or [] if isinstance(c, dict)],
        "uids": [_uid_entry(u) for u in layer.get("uids") or []],
        "contents": [{"data": _content(c)} for c in layer.get("contents") or [] if isinstance(c, dict)],
    }


def _log(entry: dict) -> dict:
    out = dict(entry)
    for key in ("servertime", "dtg", "created"):
        if key in out:
            out[key] = iso(out[key])
    return out


def detail(name: str, mission: dict | None = None) -> dict:
    """The mission detail page's one-call answer (mission_detail_api.mission_detail).
    `mission` is TAK's mission read with changes and logs, if the caller already has it."""
    if mission is None:
        mission = get_mission(name, changes=True, logs=True)
    info = to_raven(mission)
    for key in ("missionChanges", "contents", "uids", "externalData", "feeds"):
        info.pop(key, None)
    try:
        layer_list = [_layer(layer) for layer in layers(name) if isinstance(layer, dict)]
    except Exception:
        layer_list = []
    changes = sorted(
        (dict(c, timestamp=iso(c.get("timestamp")), serverTime=iso(c.get("serverTime")))
         for c in mission.get("missionChanges") or [] if isinstance(c, dict)),
        key=lambda c: c.get("serverTime") or "",
        reverse=True,
    )
    logs = sorted(
        (_log(e) for e in mission.get("logs") or [] if isinstance(e, dict)),
        key=lambda e: e.get("dtg") or "",
        reverse=True,
    )
    return {
        "mission": info,
        "subscribers": [_subscriber(s) for s in subscriptions(name) if isinstance(s, dict)],
        "contents": [_content(c) for c in mission.get("contents") or [] if isinstance(c, dict)],
        "items": [_item(u) for u in mission.get("uids") or []],
        "layers": layer_list,
        "external_data": [
            dict(e, id=e.get("id") or e.get("uid")) for e in mission.get("externalData") or [] if isinstance(e, dict)
        ],
        "feeds": [f for f in mission.get("feeds") or [] if isinstance(f, dict)],
        "changes": changes,
        "logs": logs,
    }


# --------------------------------------------------------------------------------------------
# Raven API handlers (called from raven/blueprints/raven_api/mission_api.py in TAK mode)
# --------------------------------------------------------------------------------------------

# What a user who may not open a mission doesn't get in the mission list
REDACTED_KEYS = ("contents", "uids", "missionChanges", "externalData", "feeds")

# Raven create/edit body keys -> TAK's PUT /missions/{name} query parameters
_PUT_PARAMS = {
    "chat_room": "chatRoom",
    "base_layer": "baseLayer",
    "bbox": "bbox",
    "path": "path",
    "classification": "classification",
    "expiration": "expiration",
}
_HANDLED_KEYS = {"name", "creator_uid", "groups", "password", "description", "tool", "default_role",
                 "invite_only", "keywords", "hashtags"} | set(_PUT_PARAMS)


def _user():
    from flask_security import current_user

    return current_user


def _is_admin() -> bool:
    user = _user()
    return bool(user and user.is_authenticated and user.has_role("administrator"))


def _own_eud_uids() -> set:
    from raven.extensions import db
    from raven.models.EUD import EUD

    user = _user()
    if not user or not user.is_authenticated:
        return set()
    return {uid for (uid,) in db.session.query(EUD.uid).filter(EUD.user_id == user.id).all()}


def can_view(mission: dict, own_uids: set | None = None) -> bool:
    """Admins see every TAK mission. Anyone else: missions that are neither password protected
    nor invite-only, or that one of their devices created or is subscribed to."""
    if _is_admin():
        return True
    if not (mission.get("passwordProtected") or mission.get("inviteOnly")):
        return True
    own_uids = _own_eud_uids() if own_uids is None else own_uids
    if mission.get("creatorUid") in own_uids:
        return True
    return False


def _error(message, status):
    from flask import jsonify

    return jsonify({"success": False, "error": message}), status


def _group_names(values) -> list[str] | None:
    """Group names from the UI's group values: TAK group names, or (ints) Raven group ids."""
    if not isinstance(values, list):
        return None
    from raven.extensions import db
    from raven.models.Group import Group

    names = []
    for value in values:
        if isinstance(value, bool):
            return None
        if isinstance(value, int):
            group = db.session.get(Group, value)
            if group is None:
                return None
            names.append(group.name)
        elif isinstance(value, str) and value.strip():
            names.append(value.strip())
        else:
            return None
    return list(dict.fromkeys(names))


def api_list():
    from flask import request

    from raven.tak.responses import paginate_items

    missions = [m for m in list_missions() if isinstance(m, dict)]
    for field, key in (("name", "name"), ("guid", "guid"), ("tool", "tool")):
        value = request.args.get(field)
        if value:
            missions = [m for m in missions if str(m.get(key) or "") == value]
    callsigns = _callsigns(m.get("creatorUid") for m in missions)
    own_uids = None if _is_admin() else _own_eud_uids()
    rows = []
    for mission in missions:
        row = to_raven(mission, callsigns)
        if not can_view(mission, own_uids):
            for key in REDACTED_KEYS:
                row[key] = []
        rows.append(row)
    return paginate_items(rows)


def api_create_edit(data: dict):
    import bleach
    from flask import jsonify

    if not data.get("name") or not data.get("creator_uid"):
        return _error("Please provide a mission name and creator UID", 400)
    name = bleach.clean(str(data["name"]))
    creator_uid = bleach.clean(str(data["creator_uid"]))

    unknown = [key for key in data if key not in _HANDLED_KEYS]
    if unknown:
        return _error(f"Invalid property: {unknown[0]}", 400)

    groups = None
    if data.get("groups") is not None:
        groups = _group_names(data["groups"])
        if groups is None:
            return _error("Invalid group id", 400)

    extra = {param: data.get(key) for key, param in _PUT_PARAMS.items() if data.get(key) not in (None, "")}
    existing = find_mission(name)
    if existing is None:
        if data.get("password"):
            extra["password"] = str(data["password"])
        put_mission(
            name,
            creator_uid,
            groups=groups,
            description=data.get("description"),
            tool=data.get("tool") or "public",
            default_role=tak_role(data.get("default_role")) or SUBSCRIBER,
            invite_only=data.get("invite_only"),
            extra=extra,
        )
    else:
        if not _is_admin() and existing.get("creatorUid") not in _own_eud_uids():
            return _error("Only an admin or the mission creator can change this mission", 403)
        owner = existing.get("creatorUid") or creator_uid
        put_mission(
            name,
            owner,
            groups=groups or None,
            description=data.get("description"),
            tool=data.get("tool") or existing.get("tool") or "public",
            default_role=tak_role(data.get("default_role")),
            invite_only=data.get("invite_only"),
            extra=extra,
        )
        if "password" in data:
            if data["password"]:
                set_password(name, str(data["password"]), owner)
            elif existing.get("passwordProtected"):
                remove_password(name, owner)

    keywords = data.get("keywords") if data.get("keywords") is not None else data.get("hashtags")
    if isinstance(keywords, str):
        keywords = [k.strip() for k in keywords.split(",") if k.strip()]
    if isinstance(keywords, list):
        set_keywords(name, [str(k) for k in keywords], creator_uid)
    return jsonify({"success": True})


def api_delete(name: str):
    from flask import jsonify

    mission = find_mission(name)
    if mission is None:
        return _error(f"Mission {name} not found", 404)
    delete_mission(name, mission.get("creatorUid") or "")
    return jsonify({"success": True})


def api_invite(mission_name: str, uid: str):
    from flask import jsonify

    from raven.tak.responses import tak_conflict

    mission = find_mission(mission_name)
    if mission is None or not can_view(mission):
        return _error(f"Mission not found: {mission_name}", 404)
    if mission.get("passwordProtected") and not _is_admin():
        # TAK can't check a mission password for Raven, so only admins invite to these
        return tak_conflict("Ask an administrator to invite devices to a password-protected mission")
    invite(mission_name, uid, mission.get("creatorUid") or "")
    return jsonify({"success": True})


def _visible_or_404(name: str):
    mission = find_mission(name)
    if mission is None or not can_view(mission):
        return None
    return mission


def api_detail(name: str):
    from flask import jsonify

    try:
        mission = get_mission(name, changes=True, logs=True)
    except TakApiError as e:
        if e.status != 404:
            raise
        mission = None
    if mission is None or not can_view(mission):
        return _error(f"Mission {name} not found", 404)
    return jsonify(detail(name, mission))


def api_download(name: str, kind: str):
    from flask import Response
    from werkzeug.utils import secure_filename

    from raven.audit import record_audit_event

    if _visible_or_404(name) is None:
        return _error(f"Mission {name} not found", 404)
    stem = secure_filename(name) or "mission"
    if kind == "kml":
        body, mimetype, filename, action = kml(name), "application/vnd.google-earth.kml+xml", f"{stem}.kml", "mission_kml_export"
        details = f"Exported mission {name} as KML"
    else:
        body, mimetype, filename, action = archive(name), "application/zip", f"{stem}.zip", "mission_archive_export"
        details = f"Downloaded the archive of mission {name}"
    record_audit_event("missions", action, username=_user().username, details=details)
    return Response(body, mimetype=mimetype, headers={"Content-Disposition": f'attachment; filename="{filename}"'})
