"""TAK Server mode: client certificates come from TAK Server's CA.

List / revoke / download: /Marti/api/certadmin/cert* (CertManagerAdminApi, under /Marti/api).
Revoke is DELETE /Marti/api/certadmin/cert/{hash}; TAK then refuses the certificate. New
certificates are made by raven-tak-helper (TAK's own makeCert.sh, run as user tak), and packed
into the same ATAK connection package Raven hands out, pointing at TAK's streaming port.

Handlers back the existing /api/certificate(s) routes and return a Flask response.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import io
import os
import re
import shutil
import uuid
import zipfile
from urllib.parse import urlparse
from xml.sax.saxutils import escape, quoteattr

from flask import current_app as app
from flask import jsonify, request, send_file
from flask_babel import gettext
from flask_security import current_user

from raven.extensions import db, logger
from raven.tak import helper_client, responses
from raven.tak import users as tak_users
from raven.tak.client import TakApiError, get_client

CERTADMIN = "/Marti/api/certadmin/cert"
_CN_RE = re.compile(r"(?:^|[,/])\s*CN\s*=\s*([^,/]+)", re.IGNORECASE)
_HASH_RE = re.compile(r"^[A-Fa-f0-9]{16,128}$")
INNER_FOLDER = "5c2bfcae3d98c9f4d262172df99ebac5"
OUTER_FOLDER = "80b828699e074a239066d454a76284eb"
TRUSTSTORE_FILENAME = "truststore-root.p12"


# --------------------------------------------------------------------------------- mapping


def _date(value):
    """TAK's dates ("yyyy-MM-dd'T'HH:mm:ss.S'Z'", or epoch ms) -> ISO 8601 UTC, or None."""
    if value in (None, ""):
        return None
    try:
        if isinstance(value, (int, float)):
            moment = datetime.datetime.fromtimestamp(value / 1000, datetime.timezone.utc)
        else:
            text = str(value).strip().replace("Z", "+00:00")
            moment = datetime.datetime.fromisoformat(text)
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=datetime.timezone.utc)
        return moment.astimezone(datetime.timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        return str(value)


def common_name(dn) -> str | None:
    match = _CN_RE.search(dn or "")
    return match.group(1).strip() if match else None


def normalize_serial(value) -> str | None:
    if value is None:
        return None
    text = str(value).strip().replace(":", "").upper()
    if text.startswith("0X"):
        text = text[2:]
    if not text:
        return None
    if not re.fullmatch(r"[0-9A-F]+", text):
        # TAK reports BigInteger.toString(): decimal digits are hex-valid too, so this is rare
        return text
    return text.lstrip("0") or "0"


def cert_item(cert: dict) -> dict:
    """A TakCert in the shape of Certificate.revocation_json(), plus TAK's own fields."""
    cn = common_name(cert.get("subjectDn"))
    user_dn = cert.get("userDn")
    username = (common_name(user_dn) if user_dn and "=" in user_dn else user_dn) or cn
    expires = _date(cert.get("expirationDate"))
    revoked = _date(cert.get("revocationDate"))
    if revoked:
        status = "revoked"
    elif expires and expires < datetime.datetime.now(datetime.timezone.utc).isoformat():
        status = "expired"
    else:
        status = "valid"
    return {
        "id": cert.get("id"),
        "common_name": cn,
        "username": username,
        "callsign": None,
        "eud_uid": cert.get("clientUid"),
        "expiration_date": expires,
        "issuance_date": _date(cert.get("issuanceDate")),
        "serial_number": normalize_serial(cert.get("serialNumber")),
        "revoked_at": revoked,
        "revocation_reason": None,
        "status": status,
        "enrollment_blocked": False,
        "source": "tak",
        "hash": cert.get("hash"),
        "serialNumber": cert.get("serialNumber"),
        "subjectDn": cert.get("subjectDn"),
        "creatorDn": cert.get("creatorDn"),
    }


def tak_certs(username=None, client=None) -> list[dict]:
    client = client or get_client()
    params = {"username": username} if username else None
    rows = client.data("GET", CERTADMIN, params=params) or []
    return [cert_item(row) for row in rows if isinstance(row, dict)]


def _find(certs, **match):
    for cert in certs:
        if all(cert.get(k) is not None and cert.get(k) == v for k, v in match.items()):
            return cert
    return None


# ------------------------------------------------------------------------------ listing


def list_certificates():
    """GET /api/certificates[?username=]"""
    from raven import cert_revocation

    username = (request.args.get("username") or "").strip()
    try:
        certs = tak_certs()
    except TakApiError as e:
        return responses.tak_failure(e, "list certificates")
    if username:
        lowered = username.lower()
        certs = [
            c for c in certs if (c["username"] or "").lower() == lowered or (c["common_name"] or "").lower() == lowered
        ]
    certs.sort(key=lambda c: (c.get("issuance_date") or "", c.get("id") or 0), reverse=True)
    return jsonify(
        {
            "success": True,
            "results": certs,
            "reasons": list(cert_revocation.REVOCATION_REASONS),
            "crl_next_update": None,
            "source": "tak",
        }
    )


# ------------------------------------------------------------------------------ revoking


def _revoke(certs, reason, note, client):
    """Revokes each still-valid cert by hash. Returns (revoked items, skipped items)."""
    from raven.audit import record_audit_event

    revoked, skipped = [], []
    for cert in certs:
        if cert["status"] == "revoked" or not cert.get("hash"):
            skipped.append(cert)
            continue
        client.request("DELETE", f"{CERTADMIN}/{cert['hash']}")
        cert = dict(cert, status="revoked", revoked_at=datetime.datetime.now(datetime.timezone.utc).isoformat())
        revoked.append(cert)
        details = f"TAK Server certificate {cert['common_name']} (serial {cert['serial_number']}) revoked: {reason}"
        if note:
            details += ". " + note
        record_audit_event(
            "certificate", "cert_revoked", username=cert["username"], actor=current_user.username, details=details
        )
        logger.warning(details + " by " + current_user.username)
    return revoked, skipped


def _lock_out(username, why):
    """Sets an unknown TAK password, like reset_user_password() does for Raven accounts."""
    from raven.audit import record_audit_event

    if not username:
        return False
    try:
        if tak_users._set_password(username, tak_users.temp_password()) is not None:
            return False
    except TakApiError as e:
        logger.error(f"Could not reset {username}'s TAK Server password: {e}")
        return False
    record_audit_event(
        "security", "password_reset", username=username, actor=current_user.username,
        details=f"{why}: TAK Server password replaced with a random one",
    )
    return True


def _result(revoked, skipped, password_reset=None):
    return jsonify(
        {
            "success": True,
            "revoked": revoked,
            "skipped": skipped,
            # TAK Server drops the revoked certificate's connections itself
            "kick_sent": True,
            "sessions_disconnected": [],
            "enrollment_blocked": [],
            "password_reset": password_reset,
            "source": "tak",
        }
    )


def _reason_and_note():
    from raven.blueprints.raven_api.certificate_api import _reason_and_note as raven_reason_and_note

    return raven_reason_and_note()


def _reset_flag(default):
    value = (request.get_json(silent=True) or {}).get("reset_password")
    return default if value is None else value is True


def revoke_certificate(cert_id):
    """POST /api/certificates/<id>/revoke (TAK's certificate id)"""
    reason, note, error = _reason_and_note()
    if error:
        return error
    client = get_client()
    try:
        cert = _find(tak_certs(client=client), id=cert_id)
        if cert is None:
            return responses.error(gettext("No such certificate"), 404)
        if cert["status"] == "revoked":
            return responses.error(gettext("This certificate is already revoked"))
        protected = _protected(cert)
        if protected:
            return protected
        revoked, skipped = _revoke([cert], reason, note, client)
    except TakApiError as e:
        return responses.tak_failure(e, "revoke the certificate")
    password_reset = None
    if _reset_flag(False):
        password_reset = _lock_out(cert["username"], f"Certificate {cert['serial_number']} revoked")
    return _result(revoked, skipped, password_reset)


def revoke_certificate_by_serial():
    """POST /api/certificates/revoke {"serial"} or {"hash"}"""
    reason, note, error = _reason_and_note()
    if error:
        return error
    body = request.get_json(silent=True) or {}
    wanted_hash = str(body.get("hash") or "").strip()
    serial = normalize_serial(body.get("serial"))
    if wanted_hash and not _HASH_RE.match(wanted_hash):
        if not serial:
            return responses.error(gettext("Invalid certificate hash"))
        wanted_hash = ""
    if not wanted_hash and not serial:
        return responses.error(gettext("Invalid serial number"))
    client = get_client()
    try:
        certs = tak_certs(client=client)
        matches = []
        if wanted_hash:
            matches = [c for c in certs if (c.get("hash") or "").lower() == wanted_hash.lower()]
        # the hash wins; the serial is the fallback
        if not matches and serial:
            matches = [c for c in certs if c.get("serial_number") == serial]
        if not matches:
            return responses.error(gettext("TAK Server has no certificate with that serial number or hash"), 404)
        if all(c["status"] == "revoked" for c in matches):
            return responses.error(gettext("This certificate is already revoked"))
        for cert in matches:
            protected = _protected(cert)
            if protected:
                return protected
        revoked, skipped = _revoke(matches, reason, note, client)
    except TakApiError as e:
        return responses.tak_failure(e, "revoke the certificate")
    password_reset = None
    if _reset_flag(False):
        password_reset = {
            name: _lock_out(name, "Certificate revoked") for name in sorted({c["username"] for c in revoked if c["username"]})
        }
    return _result(revoked, skipped, password_reset)


def revoke_all_user_certificates():
    """POST /api/certificates/revoke_user {"username"}"""
    from raven.blueprints.raven_api.user_api import _protected_user_response

    reason, note, error = _reason_and_note()
    if error:
        return error
    body = request.get_json(silent=True) or {}
    username = str(body.get("username") or "").strip()
    if not username:
        return responses.error(gettext("User %(username)s does not exist", username=username))
    protected = _protected_user_response(username)
    if protected:
        return protected
    client = get_client()
    try:
        lowered = username.lower()
        certs = [
            c
            for c in tak_certs(client=client)
            if (c["username"] or "").lower() == lowered or (c["common_name"] or "").lower() == lowered
        ]
        revoked, skipped = _revoke(certs, reason, note, client)
    except TakApiError as e:
        return responses.tak_failure(e, f"revoke {username}'s certificates")
    password_reset = None
    if _reset_flag(True) and not tak_users.is_raven_account(username):
        password_reset = _lock_out(username, "All certificates revoked")
    return _result(revoked, skipped, password_reset)


def _protected(cert):
    """Raven's own admin certificate (and protected system accounts) can't be revoked here."""
    from raven.blueprints.raven_api.user_api import _protected_user_response

    admin_cn = admin_cert_cn()
    if admin_cn and admin_cn in (cert.get("common_name"), cert.get("username")):
        return responses.error(
            gettext("This is the certificate Raven uses to talk to TAK Server and can't be revoked here"), 403
        )
    for name in (cert.get("username"), cert.get("common_name")):
        if name:
            protected = _protected_user_response(name)
            if protected:
                return protected
    return None


def admin_cert_cn() -> str | None:
    path = app.config.get("RAVEN_TAK_ADMIN_CERT")
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID

        with open(path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        return names[0].value if names else None
    except (OSError, TypeError, ValueError, ImportError):
        return None


def enrollment_blocks():
    return responses.conflict(gettext("Enrollment blocks are Raven's own; TAK Server handles enrollment itself"))


def download(cert_hash):
    """GET /api/tak/certificates/<hash>/download: the certificate as PEM (no private key)."""
    if not _HASH_RE.match(cert_hash or ""):
        return responses.error(gettext("Invalid certificate hash"))
    try:
        response = get_client().get(f"{CERTADMIN}/{cert_hash}/download")
    except TakApiError as e:
        return responses.tak_failure(e, "download the certificate")
    return send_file(
        io.BytesIO(response.content),
        mimetype="application/x-pem-file",
        as_attachment=True,
        download_name=f"{cert_hash[:16]}.pem",
    )


# ------------------------------------------------------------------------------ issuing


def _public_host() -> str:
    return app.config.get("RAVEN_TAK_PUBLIC_HOST") or urlparse(request.url_root).hostname or "localhost"


def _preference_xml(name, host, port, client_password, ca_password) -> str:
    truststore_location = f"/storage/emulated/0/atak/cert/{TRUSTSTORE_FILENAME}"

    def entry(key, kind, value):
        if kind == "Boolean":
            value = "true" if value else "false"
        return f'    <entry key={quoteattr(key)} class="class java.lang.{kind}">{escape(str(value))}</entry>\n'

    streams = [
        entry("count", "Integer", 1),
        entry("description0", "String", f"TAK_{host}"),
        entry("enabled0", "Boolean", True),
        entry("connectString0", "String", f"{host}:{port}:ssl"),
    ]
    preferences = [
        entry("displayServerConnectionWidget", "Boolean", True),
        entry("caLocation", "String", truststore_location),
        entry("caPassword", "String", ca_password),
        entry("clientPassword", "String", client_password),
        entry("certificateLocation", "String", f"/storage/emulated/0/atak/cert/{name}.p12"),
    ]
    return (
        "<?xml version='1.0' standalone='yes'?>\n<preferences>\n"
        '  <preference version="1" name="cot_streams">\n' + "".join(streams) + "  </preference>\n"
        '  <preference version="1" name="com.atakmap.app_preferences">\n' + "".join(preferences) + "  </preference>\n"
        "</preferences>\n"
    )


def _manifest_xml(name, entries) -> str:
    contents = "".join(f'    <Content ignore="false" zipEntry={quoteattr(e)}/>\n' for e in entries)
    return (
        '<MissionPackageManifest version="2">\n  <Configuration>\n'
        f'    <Parameter name="uid" value={quoteattr(str(uuid.uuid4()))}/>\n'
        f'    <Parameter name="name" value={quoteattr(name)}/>\n'
        '    <Parameter name="onReceiveDelete" value="true"/>\n'
        "  </Configuration>\n  <Contents>\n" + contents + "  </Contents>\n</MissionPackageManifest>\n"
    )


def build_package(name, client_p12: bytes, client_password, truststore_p12: bytes, ca_password, host, port) -> bytes:
    """The ATAK/WinTAK enrollment data package (<name>_CONFIG.zip), as Raven mode builds it."""
    inner_entries = [
        f"{INNER_FOLDER}/preference.pref",
        f"{INNER_FOLDER}/{TRUSTSTORE_FILENAME}",
        f"{INNER_FOLDER}/{name}.p12",
    ]
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(inner_entries[0], _preference_xml(name, host, port, client_password, ca_password))
        z.writestr(inner_entries[1], truststore_p12)
        z.writestr(inner_entries[2], client_p12)
        z.writestr("MANIFEST/manifest.xml", _manifest_xml(f"TAK_{host}", inner_entries))
    outer_entry = f"{OUTER_FOLDER}/{name}.zip"
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(outer_entry, inner.getvalue())
        z.writestr("MANIFEST/manifest.xml", _manifest_xml(f"TAK_{host}_CONFIG", [outer_entry]))
    return outer.getvalue()


def issue_certificate_package():
    """POST /api/certificate {"username", "uid"?, "download"?}: a TAK client certificate made by
    raven-tak-helper, packed for ATAK. Same answer as Raven mode."""
    import bleach
    import sqlalchemy

    from raven.audit import record_audit_event
    from raven.models.Certificate import Certificate
    from raven.models.DataPackage import DataPackage

    body = request.get_json(silent=True) or {}
    if "username" not in body:
        return responses.error(gettext("Please specify a callsign"))
    requested = bleach.clean(str(body.get("username")))
    is_self = requested == current_user.username
    if not is_self and not current_user.has_role("administrator"):
        return responses.error(gettext("You may only generate a certificate for yourself"), 403)

    user = tak_users.raven_row(requested)
    try:
        if user is None:
            if not tak_users.tak_user_exists(requested):
                return responses.error(gettext("Invalid username: %(username)s", username=requested))
            user = tak_users.link_user(requested)
        made = helper_client.call("make_client", name=user.username)
        trust = helper_client.call("truststore")
    except TakApiError as e:
        return responses.tak_failure(e, f"make a certificate for {requested}")
    username = user.username

    client_p12 = base64.b64decode(made["p12_b64"])
    truststore = base64.b64decode(trust["p12_b64"])
    host = _public_host()
    port = app.config.get("RAVEN_TAK_STREAMING_PORT") or 8089
    package = build_package(
        username, client_p12, made.get("password") or "atakatak", truststore, trust.get("password") or "atakatak",
        host, port,
    )  # fmt: skip
    filename = f"{username}_CONFIG.zip"
    file_hash = hashlib.sha256(package).hexdigest()

    folder = os.path.join(app.config.get("RAVEN_DATA_FOLDER"), "tak", "packages", username)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    package_path = os.path.join(folder, filename)
    with open(package_path, "wb") as f:
        f.write(package)
    upload_folder = app.config.get("UPLOAD_FOLDER")
    os.makedirs(upload_folder, exist_ok=True)
    shutil.copyfile(package_path, os.path.join(upload_folder, f"{file_hash}.zip"))

    uid = body.get("uid") or None
    row = db.session.query(DataPackage).filter_by(filename=filename).first()
    if row is None:
        row = DataPackage()
        row.filename = filename
    row.keywords = None
    row.tool = "private"
    row.creator_uid = uid
    row.submission_time = datetime.datetime.now(datetime.timezone.utc)
    row.mime_type = "application/x-zip-compressed"
    row.size = len(package)
    row.hash = file_hash
    row.submission_user = user.id
    try:
        db.session.add(row)
        db.session.commit()
    except sqlalchemy.exc.IntegrityError as e:
        db.session.rollback()
        logger.error(f"Failed to save the certificate package for {username}: {e}")
        return responses.error(gettext("Failed to save certificate for %(username)s", username=username))

    serial = None
    try:
        from raven import cert_revocation

        serial = cert_revocation.serial_from_pem(made["pem"].encode())
    except BaseException as e:
        logger.warning(f"Could not read the serial of {username}'s new TAK certificate: {e}")

    certificate = Certificate()
    certificate.common_name = username
    certificate.username = username
    # makeCert.sh: -days 730; server-local time, like the rest of this column
    certificate.expiration_date = datetime.datetime.now() + datetime.timedelta(days=730)
    certificate.server_address = host
    certificate.server_port = port
    certificate.truststore_filename = TRUSTSTORE_FILENAME
    certificate.user_cert_filename = f"{username}.p12"
    certificate.data_package_id = row.id
    certificate.serial_number = serial
    db.session.add(certificate)
    db.session.commit()

    record_audit_event(
        "certificate",
        "cert_issued",
        username=username,
        actor=current_user.username,
        details=f"TAK Server certificate package {filename} issued"
        + (" (existing certificate handed out again)" if made.get("existing") else ""),
    )
    if body.get("download"):
        record_audit_event(
            "enrollment", "enroll_zip", username=username, actor=current_user.username,
            details=f"Certificate package {filename} downloaded from the web UI",
        )  # fmt: skip
        return send_file(package_path, mimetype="application/zip", as_attachment=True, download_name=filename)
    return jsonify(
        {"success": True, "hash": file_hash, "filename": filename, "cert_validity_days": 730, "source": "tak"}
    )
