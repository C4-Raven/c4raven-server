"""TAK Server mode: groups and memberships live in TAK Server.

Group list: GET /Marti/api/groups/all (GroupsApi, one entry per group and direction). Members:
/Marti/api/user-management/api/users-in-group/{group} and update-groups / update-group-users
(file users). TAK has no empty groups (a file group exists while someone is in it) and no group
policies, expiries or pairwise links, so those actions answer 409.

Handlers back the existing /api/groups* routes in group_api.py and return a Flask response.
"""

from __future__ import annotations

import bleach
from flask import jsonify, request
from flask_babel import gettext
from flask_security import current_user

from raven.tak import responses
from raven.tak import users as tak_users
from raven.tak.client import TakApiError, get_client

ANON = "__ANON__"


def _clean(value) -> str:
    return bleach.clean(str(value)) if value is not None else ""


def _json() -> dict:
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) else {}


def _audit(action, details, username=None):
    from raven.audit import record_audit_event
    from raven.group_policy import AUDIT_CATEGORY

    record_audit_event(AUDIT_CATEGORY, action, username=username, actor=current_user.username, details=details)


def tak_groups(client=None, username=None) -> list[dict]:
    """TAK's groups merged by name: {name, directions, created, type, bitpos, description}."""
    client = client or get_client()
    if username:
        rows = client.data("GET", "/Marti/api/groups/user", params={"username": username}) or []
    else:
        rows = client.data("GET", "/Marti/api/groups/all", params={"useCache": "true"}) or []
    merged: dict[str, dict] = {}
    for row in rows:
        if not isinstance(row, dict) or not row.get("name"):
            continue
        name = str(row["name"])
        group = merged.setdefault(
            name,
            {
                "name": name,
                "directions": set(),
                "created": row.get("created"),
                "type": row.get("type"),
                "bitpos": row.get("bitpos"),
                "description": row.get("description") or None,
                "distinguishedName": row.get("distinguishedName"),
            },
        )
        if row.get("direction") in ("IN", "OUT"):
            group["directions"].add(row["direction"])
    return list(merged.values())


def _direction_label(directions) -> str | None:
    directions = set(directions or ())
    if {"IN", "OUT"} <= directions:
        return "both"
    return next(iter(directions), None)


def _group_item(group: dict, members: dict[str, set[str]] | None) -> dict:
    """Group.to_json()'s shape, from TAK's data."""
    bitpos = group.get("bitpos")
    item = {
        "id": None,
        "name": group["name"],
        "distinguishedName": group.get("distinguishedName"),
        "created": group.get("created"),
        "type": group.get("type"),
        "bitpos": f"{bitpos:b}" if isinstance(bitpos, int) else bitpos,
        "description": group.get("description"),
        "default_access": "both",
        "auto_join": False,
        "default_membership_days": None,
        "locked": False,
        "missions": [],
        "direction": _direction_label(group.get("directions")),
        "directions": sorted(group.get("directions") or ()),
        "source": "tak",
    }
    if members is None:
        item["users"] = []
        item["member_count"] = None
    else:
        item["users"] = [{"id": None, "username": name} for name in sorted(members)]
        item["member_count"] = len(members)
    return item


def _members(name, client):
    try:
        return tak_users.users_in_group(name, client)
    except TakApiError:
        # Not a file group (LDAP, or only on connected EUDs): no member list
        return None


def get_groups():
    """GET /api/groups: paginated, with members for the groups on the page."""
    try:
        page = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 10))
    except (TypeError, ValueError):
        return responses.error("Invalid page or per_page number")
    if page < 1 or per_page < 1:
        return responses.error("Invalid page or per_page number")
    client = get_client()
    try:
        groups = tak_groups(client)
        names = set(tak_users.list_group_names(client))
    except TakApiError as e:
        return responses.tak_failure(e, "list groups")
    # File groups nobody is connected with yet are only in the user file
    known = {g["name"] for g in groups}
    for name in sorted(names - known):
        groups.append({"name": name, "directions": set(), "type": "SYSTEM", "bitpos": None, "created": None})

    wanted = request.args.get("name")
    if wanted:
        groups = [g for g in groups if g["name"] == _clean(wanted) or g["name"] == wanted]
    reverse = request.args.get("sort_direction") == "desc"
    groups.sort(key=lambda g: g["name"].lower(), reverse=reverse)
    total = len(groups)
    start = (page - 1) * per_page
    results = [_group_item(g, _members(g["name"], client)) for g in groups[start : start + per_page]]
    return jsonify(
        {
            "results": results,
            "total_pages": (total + per_page - 1) // per_page,
            "current_page": page,
            "per_page": per_page,
            "total": total,
        }
    )


def get_all_groups():
    """GET /api/groups/all: every group for admins, the caller's own groups otherwise."""
    is_admin = current_user.has_role("administrator")
    try:
        groups = tak_groups(username=None if is_admin else current_user.username)
    except TakApiError as e:
        return responses.tak_failure(e, "list groups")
    if not is_admin:
        groups = [g for g in groups if "OUT" in g["directions"]]
    groups.sort(key=lambda g: g["name"].lower())
    return jsonify([_group_item(g, None) for g in groups])


def get_group_members():
    """GET /api/groups/members?name="""
    name = request.args.get("name")
    if not name:
        return responses.error("Please specify a group name")
    try:
        members = tak_users.users_in_group(_clean(name))
    except TakApiError as e:
        return responses.tak_failure(e, "list the group's members")
    rows = []
    for username in sorted(members):
        for direction in sorted(members[username]):
            rows.append({"username": username, "direction": direction, "active": True, "expires_at": None})
    return jsonify(rows)


def _access_directions(value):
    if not isinstance(value, str):
        return None
    value = value.strip()
    if value.lower() == "both":
        return {"IN", "OUT"}
    if value.upper() in ("IN", "OUT"):
        return {value.upper()}
    return None


def _member_guard(username):
    from raven.blueprints.raven_api.group_api import _is_protected, _protected_refusal

    if _is_protected(username):
        return _protected_refusal(username)
    if tak_users.is_raven_account(username):
        return responses.conflict(
            gettext("%(username)s is a Raven web account; TAK Server groups are for TAK users", username=username)
        )
    return None


def remove_user_from_group():
    """DELETE /api/groups/members?username=&group_name=&direction="""
    username = request.args.get("username")
    group_name = request.args.get("group_name")
    direction = request.args.get("direction")
    if not username or not group_name or not direction:
        return responses.error(gettext("Please provide the username, group name, and direction"))
    username, group_name = _clean(username), _clean(group_name)
    directions = _access_directions(direction)
    if directions is None:
        return responses.error(gettext("Invalid direction: %(direction)s", direction=_clean(direction)))
    refused = _member_guard(username)
    if refused:
        return refused
    response = tak_users.change_memberships(username, {group_name: directions}, add=False)
    if not isinstance(response, tuple):
        _audit("member_removed", f"Group: {group_name} · {'/'.join(sorted(directions))} · TAK Server", username=username)
    return response


def update_group_member():
    """PATCH /api/groups/members {"username", "group_name", "access"}"""
    data = _json()
    username, group_name = data.get("username"), data.get("group_name")
    if not username or not group_name:
        return responses.error(gettext("Please provide the username and group name"))
    if data.get("expires_at"):
        return responses.conflict(gettext("TAK Server group memberships don't expire"))
    if "access" not in data:
        return responses.error(gettext("Nothing to change: provide access and/or expires_at"))
    directions = _access_directions(data.get("access"))
    if directions is None:
        return responses.error(gettext("access must be both, IN or OUT"))
    username, group_name = _clean(username), _clean(group_name)
    refused = _member_guard(username)
    if refused:
        return refused
    response = tak_users.change_memberships(username, {group_name: directions}, add=True, replace=True)
    if not isinstance(response, tuple):
        _audit(
            "member_access_changed",
            f"Group: {group_name} · Access: {'/'.join(sorted(directions))} · TAK Server",
            username=username,
        )
    return response


def add_user_to_group():
    """PUT /api/groups {"users": [...], "group_name", "direction"}. TAK creates the group with its
    first member."""
    data = _json()
    users, group_name, direction = data.get("users"), data.get("group_name"), data.get("direction")
    if users is None or group_name is None or direction is None:
        return responses.error(gettext("Please provide a list of users, group name, and direction"))
    if not isinstance(users, list):
        return responses.error(gettext("users must be a list of usernames"))
    if data.get("expires_at"):
        return responses.conflict(gettext("TAK Server group memberships don't expire"))
    directions = _access_directions(direction)
    if directions is None:
        return responses.error(gettext("Direction must be IN, OUT or BOTH"))
    group_name = _clean(group_name).strip()
    if not group_name:
        return responses.error(gettext("Missing name"))
    for username in users:
        username = _clean(username)
        refused = _member_guard(username)
        if refused:
            return refused
        response = tak_users.change_memberships(username, {group_name: directions}, add=True)
        if isinstance(response, tuple):
            return response
        _audit("member_added", f"Group: {group_name} · {'/'.join(sorted(directions))} · TAK Server", username=username)
    return jsonify({"success": True})


def delete_group():
    """DELETE /api/groups?group_name=: takes every file user out of the group."""
    group_name = request.args.get("group_name")
    if not group_name:
        return responses.error(gettext("Missing group name"))
    group_name = _clean(group_name)
    if group_name == ANON:
        return responses.error(gettext("The __ANON__ group cannot be deleted"))
    client = get_client()
    try:
        members = tak_users.users_in_group(group_name, client)
        if not members:
            return responses.error(gettext("No such group: %(group_name)s", group_name=group_name), 404)
        client.request(
            "PUT",
            f"{tak_users.UM}/update-group-users",
            json={
                "groupname": group_name,
                "usersInGroupList": [],
                "usersInGroupListIN": [],
                "usersInGroupListOUT": [],
            },
        )
    except TakApiError as e:
        return responses.tak_failure(e, f"delete {group_name}")
    _audit("group_deleted", f"Group: {group_name} · Members: {len(members)} · TAK Server")
    return jsonify({"success": True})


def add_group():
    return responses.conflict(
        gettext("TAK Server creates a group when its first user is added: add users to the new group name instead")
    )


def policies():
    return responses.conflict(gettext("TAK Server groups have no Raven policies (auto-join, expiry, locking)"))


def visibility():
    return responses.conflict(gettext("Who Can See Whom is not available on TAK Server: use TAK's groups instead"))
