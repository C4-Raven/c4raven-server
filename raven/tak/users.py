"""TAK Server mode: EUD users and their group memberships live in TAK Server.

TAK's file-user API is /Marti/api/user-management/api/* (FileUserAccountManagementApi extends
BaseRestController, whose class mapping is /Marti/api; TAK's own user manager page calls these
paths). Raven keeps a user row only for web access: its own web accounts (source NULL) and TAK
accounts linked on first web login or when an admin grants them web access (source "tak").

The handlers here back the existing /api/user* routes in user_api.py. Each returns a Flask
response, or None when the username is one of Raven's own web accounts, which the Raven code
path then handles as before.
"""

from __future__ import annotations

import re
import secrets
import string

import bleach
from flask import current_app as app
from flask import jsonify, request
from flask_babel import gettext
from flask_security import current_user

from raven.extensions import db, logger
from raven.tak import responses
from raven.tak.client import TakApiError, get_client

UM = "/Marti/api/user-management/api"
SOURCE_TAK = "tak"

# FileUserAccountManagementApi's own rules (its error messages)
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{4,}$")
PASSWORD_SPECIALS = "-_!@#$%^&*(){}[]+=~`|:;<>,./?"
PASSWORD_MIN = 15
# Temporary passwords: TAK's special characters minus the ones Raven refuses (@ and :)
_TEMP_SPECIALS = "-_!#%^&+=~.?"
_TEMP_LETTERS = "".join(c for c in string.ascii_letters + string.digits if c not in "0OoIl1")
_TEMP_LENGTH = 16
_TRUTHY = ("1", "true", "yes")


# ------------------------------------------------------------------------------ TAK calls


def list_usernames(client=None) -> list[str]:
    client = client or get_client()
    rows = client.data("GET", f"{UM}/list-users") or []
    names = []
    for row in rows:
        name = row.get("username") if isinstance(row, dict) else row
        if name and name not in names:
            names.append(str(name))
    return names


def list_group_names(client=None) -> list[str]:
    client = client or get_client()
    rows = client.data("GET", f"{UM}/list-groupnames") or []
    names = []
    for row in rows:
        name = row.get("groupname") if isinstance(row, dict) else row
        if name and name not in names:
            names.append(str(name))
    return names


def _list(value) -> list[str]:
    return [str(v) for v in (value or []) if v]


def groups_for_user(username: str, client=None) -> dict[str, set[str]]:
    """{group name: {"IN", "OUT"}} for one TAK user. groupList means both directions."""
    client = client or get_client()
    body = client.data("GET", f"{UM}/get-groups-for-user/{username}") or {}
    memberships: dict[str, set[str]] = {}
    for name in _list(body.get("groupList")):
        memberships.setdefault(name, set()).update(("IN", "OUT"))
    for key, direction in (("groupListIN", "IN"), ("groupListOUT", "OUT")):
        for name in _list(body.get(key)):
            memberships.setdefault(name, set()).add(direction)
    return memberships


def users_in_group(group: str, client=None) -> dict[str, set[str]]:
    """{username: {"IN", "OUT"}} for one TAK group."""
    client = client or get_client()
    body = client.data("GET", f"{UM}/users-in-group/{group}") or {}
    members: dict[str, set[str]] = {}
    for name in _list(body.get("usersInGroupList")):
        members.setdefault(name, set()).update(("IN", "OUT"))
    for key, direction in (("usersInGroupListIN", "IN"), ("usersInGroupListOUT", "OUT")):
        for name in _list(body.get(key)):
            members.setdefault(name, set()).add(direction)
    return members


def _split(memberships: dict[str, set[str]]):
    both = sorted(g for g, d in memberships.items() if {"IN", "OUT"} <= d)
    only_in = sorted(g for g, d in memberships.items() if d == {"IN"})
    only_out = sorted(g for g, d in memberships.items() if d == {"OUT"})
    return both, only_in, only_out


def set_groups_for_user(username: str, memberships: dict[str, set[str]], client=None) -> None:
    """Replaces the user's TAK groups (update-groups takes the full lists)."""
    client = client or get_client()
    both, only_in, only_out = _split({g: d for g, d in memberships.items() if d})
    client.request(
        "PUT",
        f"{UM}/update-groups",
        json={"username": username, "groupList": both, "groupListIN": only_in, "groupListOUT": only_out},
    )


def membership_map(client=None) -> dict[str, dict[str, set[str]]]:
    """{username: {group: directions}} for every TAK user, one call per group."""
    client = client or get_client()
    result: dict[str, dict[str, set[str]]] = {}
    for group in list_group_names(client):
        for username, directions in users_in_group(group, client).items():
            result.setdefault(username, {}).setdefault(group, set()).update(directions)
    return result


def tak_user_exists(username: str, client=None) -> bool:
    return username in list_usernames(client)


# --------------------------------------------------------------------------- validation


def password_problem(password: str) -> str | None:
    if (
        len(password or "") < PASSWORD_MIN
        or not re.search(r"[a-z]", password)
        or not re.search(r"[A-Z]", password)
        or not re.search(r"[0-9]", password)
        or not any(c in PASSWORD_SPECIALS for c in password)
    ):
        return gettext(
            "TAK Server passwords need at least %(n)s characters, with an uppercase letter, a lowercase "
            "letter, a number and one of %(specials)s",
            n=PASSWORD_MIN,
            specials=PASSWORD_SPECIALS,
        )
    if ":" in password or "@" in password:
        return gettext("Passwords should not include @ or : characters")
    return None


def temp_password() -> str:
    while True:
        chars = [secrets.choice(_TEMP_LETTERS + _TEMP_SPECIALS) for _ in range(_TEMP_LENGTH)]
        candidate = "".join(chars)
        if password_problem(candidate) is None:
            return candidate


# --------------------------------------------------------------------------- Raven rows


def _user_model():
    from raven.models.user import User

    return User


def raven_row(username):
    if not username:
        return None
    User = _user_model()
    return db.session.query(User).filter_by(username=username).first()


def is_raven_account(username) -> bool:
    """One of Raven's own web accounts (not a TAK account)."""
    row = raven_row(username)
    return row is not None and row.source != SOURCE_TAK


def is_switched_off_default(row) -> bool:
    """Raven's own first account, switched off and never used (seed_admin.py --disable-default)."""
    from flask_security import verify_password

    from raven.app import FIRST_ADMIN_USERNAMES
    from raven.models.user import DEFAULT_PASSWORD

    return bool(
        row.source != SOURCE_TAK
        and row.username in FIRST_ADMIN_USERNAMES
        and not row.active
        and row.force_password_change
        and row.password
        and verify_password(DEFAULT_PASSWORD, row.password)
    )


def link_user(username: str, roles=None, site_access: bool = False):
    """The Raven row of a TAK account, created (source "tak", no password) if missing."""
    datastore = app.security.datastore
    user = raven_row(username)
    if user is None:
        names = list(roles or ["user"])
        for name in names:
            datastore.find_or_create_role(name)
        user = datastore.create_user(username=username, password=None, roles=names, site_access=site_access)
        user.source = SOURCE_TAK
        db.session.commit()
        logger.info(f"Linked TAK Server account {username} to a Raven web account")
    return user


def _clean(value) -> str:
    return bleach.clean(str(value)) if value is not None else ""


def _json() -> dict:
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) else {}


def _audit(category, action, username, **kwargs):
    from raven.audit import record_audit_event

    record_audit_event(category, action, username=username, actor=current_user.username, **kwargs)


# ------------------------------------------------------------------------------ listings


def _group_rows(username, memberships):
    rows = []
    for group in sorted(memberships):
        for direction in sorted(memberships[group]):
            rows.append({"username": username, "group_name": group, "direction": direction, "active": True})
    return rows


def _tak_item(username, memberships, row):
    groups_in = sorted(g for g, d in memberships.items() if "IN" in d)
    groups_out = sorted(g for g, d in memberships.items() if "OUT" in d)
    if row is not None:
        item = row.serialize()
    else:
        item = {
            "id": None, "username": username, "active": True, "site_access": False,
            "last_login_at": None, "current_login_at": None, "last_login_ip": None,
            "current_login_ip": None, "email": None, "login_count": None, "cert_validity_days": None,
            "admin_view_areas": [], "euds": [], "video_streams": [], "roles": [],
            "protected": username in (app.config.get("RAVEN_PROTECTED_USERNAMES") or []),
        }  # fmt: skip
    item["groups"] = [{"name": g, "type": "SYSTEM", "directions": sorted(d)} for g, d in sorted(memberships.items())]
    item["group_memberships"] = _group_rows(username, memberships)
    item.update(
        source=SOURCE_TAK,
        groups_in=groups_in,
        groups_out=groups_out,
        web_access=bool(row is not None and row.active and row.site_access),
    )
    return item


def _raven_item(row):
    item = row.serialize()
    item.update(
        source="raven",
        groups_in=[],
        groups_out=[],
        web_access=bool(row.active and row.site_access),
    )
    return item


def all_items(client=None) -> list[dict]:
    """TAK's users plus Raven's own web accounts, in the shape of User.serialize()."""
    client = client or get_client()
    User = _user_model()
    names = list_usernames(client)
    members = membership_map(client)
    rows = {row.username: row for row in db.session.query(User).all()}
    items = []
    for name in names:
        row = rows.get(name)
        if row is not None and row.source != SOURCE_TAK:
            continue  # same name as a Raven account: listed once, as the Raven account
        items.append(_tak_item(name, members.get(name, {}), row))
    for row in rows.values():
        if row.source != SOURCE_TAK:
            items.append(_raven_item(row))
        elif row.username not in names:
            # Linked earlier, since removed from TAK: still listed so an admin can clean up
            item = _tak_item(row.username, {}, row)
            item["tak_missing"] = True
            items.append(item)
    return items


def _filter_usernames():
    """Usernames in the ?filter_id= user filter, or None when no filter is asked for."""
    raw = request.args.get("filter_id")
    if not raw:
        return None
    try:
        filter_id = int(raw)
    except (TypeError, ValueError):
        return set()
    from raven.models.UserFilterMember import UserFilterMember

    User = _user_model()
    rows = (
        db.session.query(User.username)
        .join(UserFilterMember, UserFilterMember.user_id == User.id)
        .filter(UserFilterMember.filter_id == filter_id)
        .all()
    )
    return {r[0] for r in rows}


def _sorted(items):
    protected = list(app.config.get("RAVEN_PROTECTED_USERNAMES") or [])
    sort_by = request.args.get("sort_by") or "username"
    reverse = request.args.get("sort_direction") == "desc"

    def key(item):
        value = item.get(sort_by)
        if isinstance(value, str):
            value = value.lower()
        return (value is None, value if value is not None else "")

    try:
        items = sorted(items, key=key, reverse=reverse)
    except TypeError:
        items = sorted(items, key=lambda i: str(i.get(sort_by)), reverse=reverse)
    # Protected system accounts first, as in Raven mode
    return sorted(items, key=lambda i: 0 if i.get("username") in protected else 1)


def get_users():
    """GET /api/users: the standard paginated listing."""
    try:
        page = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 10))
    except (TypeError, ValueError):
        return responses.error("Invalid page or per_page number")
    if page < 1 or per_page < 1:
        return responses.error("Invalid page or per_page number")
    try:
        items = all_items()
    except TakApiError as e:
        return responses.tak_failure(e, "list users")
    username = request.args.get("username")
    if username:
        items = [i for i in items if i["username"] == _clean(username)]
    wanted = _filter_usernames()
    if wanted is not None:
        items = [i for i in items if i["username"] in wanted]
    items = _sorted(items)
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


def get_all_users():
    """GET /api/users/all"""
    try:
        items = all_items()
    except TakApiError as e:
        return responses.tak_failure(e, "list users")
    wanted = _filter_usernames()
    if wanted is not None:
        items = [i for i in items if i["username"] in wanted]
    return jsonify(items)


# ------------------------------------------------------------------------ create / delete


def _wants_web_access(body, roles) -> bool:
    if (str(body.get("web_access") or "")).lower() in _TRUTHY or body.get("web_access") is True:
        return True
    return any(r not in ("user",) for r in roles)


def create_user():
    """POST /api/user/add. {"source": "raven"} makes a Raven web-only account instead (None)."""
    body = _json()
    if body.get("source") == "raven":
        return None

    username = _clean(body.get("username"))
    if not USERNAME_RE.match(username):
        return responses.error(
            gettext(
                "TAK Server usernames need at least 4 characters: letters, numbers, dots, underscores "
                "and hyphens only"
            )
        )
    password = _clean(body.get("password"))
    if password != _clean(body.get("confirm_password")):
        return responses.error(gettext("Passwords do not match"))
    problem = password_problem(password)
    if problem:
        return responses.error(problem)

    roles = [_clean(r) for r in (body.get("roles") or ["user"])]
    datastore = app.security.datastore
    for name in roles:
        if datastore.find_role(name) is None:
            return responses.error(gettext("Role %(role)s does not exist", role=name))
    if "administrator" in roles and not current_user.has_role("administrator"):
        return responses.error(gettext("Only administrators can add users to the administrators role"), 403)
    if raven_row(username) is not None:
        return responses.error(gettext("User %(username)s already exists", username=username))

    groups = [_clean(g) for g in (body.get("groups") or []) if g]
    client = get_client()
    try:
        if tak_user_exists(username, client):
            return responses.error(gettext("User %(username)s already exists", username=username))
        client.request(
            "POST",
            f"{UM}/new-user",
            json={"username": username, "password": password, "groupList": groups, "groupListIN": [], "groupListOUT": []},
        )
        # new-user answers 200 even when it refuses the input: check it is there
        if not tak_user_exists(username, client):
            return responses.error(gettext("TAK Server did not create %(username)s", username=username), 502)
    except TakApiError as e:
        return responses.tak_failure(e, f"create {username}")

    if _wants_web_access(body, roles):
        link_user(username, roles=roles, site_access=True)
    _audit("user_admin", "user_created", username, details="TAK Server user. Roles: " + ", ".join(roles))
    return jsonify({"success": True, "source": SOURCE_TAK})


def delete_user():
    """POST /api/user/delete"""
    from raven.blueprints.raven_api.user_api import _protected_user_response, _resolves_to_caller

    username = _clean(_json().get("username"))
    if is_raven_account(username):
        return None
    if _resolves_to_caller(username):
        return responses.error(gettext("You can't delete your own account"))
    protected = _protected_user_response(username)
    if protected:
        return protected

    client = get_client()
    try:
        if not tak_user_exists(username, client):
            row = raven_row(username)
            if row is None:
                return responses.error(gettext("User %(username)s does not exist", username=username))
        else:
            client.request("DELETE", f"{UM}/delete-user/{username}")
    except TakApiError as e:
        return responses.tak_failure(e, f"delete {username}")

    _drop_row(username)
    _audit("user_admin", "user_deleted", username, details="TAK Server user")
    return jsonify({"success": True})


def _drop_row(username):
    from raven.models.GroupUser import GroupUser
    from raven.models.UserFilterMember import UserFilterMember

    row = raven_row(username)
    if row is None or row.source != SOURCE_TAK:
        return
    from raven.blueprints.raven_api.user_api import _forget_routes, _release_partners

    try:
        db.session.query(GroupUser).filter(GroupUser.user_id == row.id).delete(synchronize_session=False)
        db.session.query(UserFilterMember).filter(UserFilterMember.user_id == row.id).delete(synchronize_session=False)
        unrouted = _forget_routes(row.id)
        app.security.datastore.delete_user(row)
        db.session.commit()
    except BaseException as e:
        db.session.rollback()
        logger.error(f"Failed to remove the Raven row of TAK user {username}: {e}")
        return
    _release_partners(unrouted)


# ------------------------------------------------------------------------------ passwords


def _tak_target(username):
    """(None, None) for a Raven account, else (username, error response or None)."""
    from raven.blueprints.raven_api.user_api import _protected_user_response

    if not username:
        return username, responses.error(gettext("Please specify a username"))
    if is_raven_account(username):
        return None, None
    protected = _protected_user_response(username)
    if protected:
        return username, protected
    return username, None


def _set_password(username, password, client=None):
    client = client or get_client()
    if not tak_user_exists(username, client):
        return responses.error(gettext("Could not find user %(username)s", username=username))
    client.request("PUT", f"{UM}/change-user-password", json={"username": username, "password": password})
    return None


def reset_password():
    """POST /api/user/password/reset"""
    body = _json()
    username, refused = _tak_target(_clean(body.get("username") or ""))
    if username is None:
        return None
    if refused:
        return refused
    password = _clean(body.get("new_password") or "")
    problem = password_problem(password)
    if problem:
        return responses.error(problem)
    try:
        missing = _set_password(username, password)
    except TakApiError as e:
        return responses.tak_failure(e, f"set {username}'s password")
    if missing:
        return missing
    _audit(
        "user_admin", "password_reset_by_admin", username, details="TAK Server password set by an administrator"
    )
    return jsonify({"success": True})


def issue_temp_password():
    """POST /api/user/issue_temp_password"""
    username, refused = _tak_target(_clean(_json().get("username") or ""))
    if username is None:
        return None
    if refused:
        return refused
    password = temp_password()
    try:
        missing = _set_password(username, password)
    except TakApiError as e:
        return responses.tak_failure(e, f"set {username}'s password")
    if missing:
        return missing
    _audit(
        "user_admin",
        "password_reset_by_admin",
        username,
        details="Temporary TAK Server password issued (TAK can't force a change at next login)",
    )
    return jsonify({"success": True, "password": password})


def unsupported_for_tak_user(message):
    """A 409 for a TAK user, None for a Raven account."""
    username = _clean(_json().get("username") or "")
    if is_raven_account(username):
        return None
    return responses.conflict(message)


def force_password_reset():
    return unsupported_for_tak_user(gettext("TAK Server can't make a user change their password at next login"))


def deactivate_user():
    return unsupported_for_tak_user(
        gettext("TAK Server file users can't be deactivated: delete the user or revoke their certificates")
    )


def activate_user():
    return unsupported_for_tak_user(gettext("TAK Server file users are always active"))


def prepare_web_row():
    """Site access, roles, admin areas: Raven-side settings of a TAK account. Makes sure the
    account has its Raven row, then lets the Raven code path change it (always returns None)."""
    username = _clean(_json().get("username") or "")
    if not username or raven_row(username) is not None:
        return None
    try:
        if tak_user_exists(username):
            link_user(username)
    except TakApiError as e:
        return responses.tak_failure(e, "look the user up")
    return None


# ------------------------------------------------------------------------------- groups


def get_user_groups():
    """GET /api/users/groups?username="""
    username = request.args.get("username")
    if not username:
        return responses.error(gettext("Please provide a username"))
    username = _clean(username)
    if is_raven_account(username):
        return None
    client = get_client()
    try:
        if not tak_user_exists(username, client):
            return responses.error(gettext("User %(username)s not found", username=username), 404)
        memberships = groups_for_user(username, client)
    except TakApiError as e:
        return responses.tak_failure(e, f"read {username}'s groups")
    results = [
        {"group_name": row["group_name"], "direction": row["direction"], "active": True}
        for row in _group_rows(username, memberships)
    ]
    return jsonify({"success": True, "results": results})


def add_user_to_groups():
    """PUT /api/users/groups {"username", "groups": [...], "direction": "IN"|"OUT"}"""
    from raven.blueprints.raven_api.user_api import _protected_user_response

    body = _json()
    groups = body.get("groups")
    username = body.get("username")
    direction = body.get("direction")
    if not groups or not username or not direction:
        return responses.error(gettext("Please provide a list of groups, a username, and a direction"))
    if direction not in ("IN", "OUT"):
        return responses.error(gettext("Direction must be IN or OUT"))
    username = _clean(username)
    if is_raven_account(username):
        return responses.conflict(gettext("Groups belong to TAK Server users; %(username)s is a Raven web account", username=username))
    protected = _protected_user_response(username)
    if protected:
        return protected
    return change_memberships(username, {_clean(g): {direction} for g in groups}, add=True)


def change_memberships(username, changes: dict[str, set[str]], add: bool, replace: bool = False):
    """Adds (add=True) or removes directions per group for one TAK user. replace=True sets the
    group's directions to exactly the given ones."""
    client = get_client()
    try:
        if not tak_user_exists(username, client):
            return responses.error(gettext("User %(username)s doesn't exist", username=username), 404)
        memberships = groups_for_user(username, client)
        for group, directions in changes.items():
            current = memberships.setdefault(group, set())
            if replace:
                current.clear()
                current.update(directions)
            elif add:
                current.update(directions)
            else:
                current.difference_update(directions)
        set_groups_for_user(username, memberships, client)
    except TakApiError as e:
        return responses.tak_failure(e, f"update {username}'s groups")
    return jsonify({"success": True})
