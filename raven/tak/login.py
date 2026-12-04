"""TAK Server mode: web login with a TAK Server account (RAVEN_TAK_LOGIN_ENABLE).

A username that isn't one of Raven's own web accounts is checked against TAK: HTTP Basic auth on
GET https://<tak>:8446/Marti/api/tls/config (no client certificate). 200 = valid credentials.
ROLE_ADMIN is read the same way from /Marti/api/security/isSecure, which TAK's
security-context.xml limits to ROLE_ADMIN (200 = admin, 403 = not).

The account gets a Raven row (source "tak", no password) on its first login, so 2FA, lockout and
the audit trail work as for any Raven account. TAK admins become Raven administrators with web
access; other TAK users get no web access until a Raven admin grants it.
"""

from __future__ import annotations

import ssl
from urllib.parse import urlparse

import httpx
from flask import current_app as app

from raven.extensions import db, logger
from raven.tak import client as tak_client
from raven.tak import tak_mode
from raven.tak import users as tak_users

CHECK_PATH = "/Marti/api/tls/config"
ADMIN_PATH = "/Marti/api/security/isSecure"
ADMIN_ROLE = "administrator"


class TakLoginUnavailable(Exception):
    """TAK could not be asked (down, TLS problem, unexpected answer)."""


def enabled(app_=None) -> bool:
    app_ = app_ or app
    return tak_mode(app_) and bool(app_.config.get("RAVEN_TAK_LOGIN_ENABLE", True))


def login_url(app_=None) -> str:
    app_ = app_ or app
    configured = app_.config.get("RAVEN_TAK_LOGIN_URL")
    if configured:
        return configured.rstrip("/")
    host = urlparse(app_.config.get("RAVEN_TAK_API_URL") or "https://127.0.0.1:8443").hostname or "127.0.0.1"
    if ":" in host:
        host = f"[{host}]"
    return f"https://{host}:{app_.config.get('RAVEN_TAK_ENROLLMENT_PORT') or 8446}"


def _http(app_) -> httpx.Client:
    timeout = app_.config.get("RAVEN_TAK_API_TIMEOUT", 20)
    transport = tak_client._override_transport
    if transport is not None:
        return httpx.Client(base_url=login_url(app_), transport=transport, timeout=timeout)
    ca = app_.config.get("RAVEN_TAK_CA_CERT")
    try:
        context = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
    except (OSError, ssl.SSLError) as e:
        raise TakLoginUnavailable(f"can't read TAK's CA certificate {ca}: {e}") from e
    context.check_hostname = False
    return httpx.Client(base_url=login_url(app_), verify=context, timeout=timeout)


def check_credentials(username: str, password: str, app_=None) -> bool | None:
    """True: valid TAK credentials and ROLE_ADMIN. False: valid, not an admin. None: refused.
    Raises TakLoginUnavailable when TAK can't be asked."""
    app_ = app_ or app
    auth = httpx.BasicAuth(username, password)
    try:
        with _http(app_) as http:
            response = http.get(CHECK_PATH, auth=auth)
            if response.status_code in (401, 403):
                return None
            if response.status_code != 200:
                raise TakLoginUnavailable(f"TAK Server answered HTTP {response.status_code} on {CHECK_PATH}")
            admin = http.get(ADMIN_PATH, auth=auth)
    except httpx.HTTPError as e:
        raise TakLoginUnavailable(f"TAK Server unreachable: {e}") from e
    return admin.status_code == 200


def sync_row(username: str, is_admin: bool):
    """The Raven row of a TAK account after a successful TAK login, created or updated."""
    datastore = app.security.datastore
    user = tak_users.raven_row(username)
    if user is None:
        roles = [ADMIN_ROLE] if is_admin else ["user"]
        user = tak_users.link_user(username, roles=roles, site_access=is_admin)
        return user
    # TAK decides who is a TAK admin; other Raven roles a Raven admin gave stay
    if is_admin and not user.has_role(ADMIN_ROLE):
        datastore.add_role_to_user(user, datastore.find_or_create_role(ADMIN_ROLE))
        user.site_access = True
    elif not is_admin and user.has_role(ADMIN_ROLE):
        datastore.remove_role_from_user(user, ADMIN_ROLE)
        if not user.roles:
            datastore.add_role_to_user(user, datastore.find_or_create_role("user"))
    elif is_admin and not user.site_access:
        user.site_access = True
    db.session.commit()
    return user


def validate_form(form) -> bool | None:
    """Login form check for TAK accounts. None = not a TAK login (Raven's own check runs)."""
    from flask_babel import gettext
    from flask_security.forms import LoginForm
    from flask_security.utils import get_message, hash_password

    username = (form.username.data or "").strip() if getattr(form, "username", None) else ""
    if not username or not enabled():
        return None
    row = tak_users.raven_row(username)
    # A TAK admin may have the same name as Raven's switched-off default account
    unused_default = row is not None and tak_users.is_switched_off_default(row)
    if row is not None and row.source != tak_users.SOURCE_TAK and not unused_default:
        return None

    # The field validators (required fields, CSRF), without the Raven password check
    if not super(LoginForm, form).validate():
        return False
    form.ifield = form.username
    password = form.password.data or ""
    try:
        result = check_credentials(username, password)
    except TakLoginUnavailable as e:
        logger.error(f"TAK Server login check for {username} failed: {e}")
        form.form_errors.append(gettext("TAK Server could not check this sign-in. Try again later."))
        return False
    if result is None:
        if row is None:
            # Same timing as an unknown username on the Raven path
            hash_password(password)
            form.username.errors.append(get_message("USER_DOES_NOT_EXIST")[0])
        else:
            form.password.errors.append(get_message("INVALID_PASSWORD")[0])
        return False

    if unused_default and result:
        row.source, row.password = tak_users.SOURCE_TAK, None
        row.active, row.force_password_change = True, False
        logger.info(f"TAK admin {username} took over Raven's unused default account")
    elif unused_default:
        form.username.errors.append(get_message("DISABLED_ACCOUNT")[0])
        return False

    form.user = sync_row(username, result)
    form.user_authenticated = True
    form.requires_confirmation = False
    if not form.user.is_active:
        form.username.errors.append(get_message("DISABLED_ACCOUNT")[0])
        return False
    return True
