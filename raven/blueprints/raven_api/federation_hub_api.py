import io
import os
import subprocess
import time
import traceback
import zipfile
from urllib.parse import quote, urlparse

import bleach
import requests
from flask import Blueprint
from flask import current_app as app
from flask import jsonify, make_response, request, session
from flask_babel import gettext
from flask_security import current_user, roles_required

from raven.admin_view import admin_view
from raven import fedhub_partners as fp
from raven import fedhub_routing as routing
from raven.audit import record_admin_action
from raven.extensions import db, logger
from raven.models.FederationUserRoute import FederationUserRoute  # noqa: F401 (create_all in tests)

# How long a 2FA check stays valid before the admin has to re-verify to
# download the Federation Hub admin cert again.
_FEDHUB_CERT_2FA_WINDOW_SECONDS = 300

federation_hub_api = Blueprint("federation_hub_api", __name__)

# Broker config fields that should never leave the server -- getBrokerConfig
# returns these in plaintext since Federation Hub has no separate secrets store.
_REDACTED_CONFIG_FIELDS = {"keystorePassword", "truststorePassword", "dbPassword"}


def _fedhub_request(method, path, **kwargs):
    """Proxy a request to the Federation Hub admin API, authenticating with
    Raven's dedicated fedhub-admin mTLS client cert. Federation Hub is treated
    as fully trusting whoever holds that cert -- there is no per-user identity
    on the far side, so every action here is gated by the administrator role
    on the way in.
    """
    from raven.fedhub_settings import HubNotConfigured, hub_api_configured

    if not hub_api_configured(app.config):
        raise HubNotConfigured("No Federation Hub is set up on this server")
    base = app.config.get("RAVEN_FEDHUB_API_ADDRESS")
    return requests.request(
        method,
        f"{base}{path}",
        cert=(
            app.config.get("RAVEN_FEDHUB_CLIENT_CERT"),
            app.config.get("RAVEN_FEDHUB_CLIENT_KEY"),
        ),
        verify=app.config.get("RAVEN_FEDHUB_CA_BUNDLE"),
        timeout=15,
        **kwargs,
    )


def _proxy(method, path, **kwargs):
    """Shared error handling for the simple pass-through endpoints below."""
    from raven.fedhub_settings import HubNotConfigured

    try:
        r = _fedhub_request(method, path, **kwargs)
    except HubNotConfigured:
        return jsonify({"success": False, "error": gettext("Federation Hub is not set up on this server")}), 503
    except requests.exceptions.ConnectionError:
        logger.error(traceback.format_exc())
        return jsonify({"success": False, "error": gettext("Federation Hub is not running")}), 503
    except requests.exceptions.Timeout:
        return jsonify({"success": False, "error": gettext("Federation Hub timed out")}), 504

    if r.status_code >= 400:
        return (r.text, r.status_code, {"Content-Type": r.headers.get("Content-Type", "application/json")})

    if not r.content:
        return "", r.status_code

    return (r.content, r.status_code, {"Content-Type": r.headers.get("Content-Type", "application/json")})


@federation_hub_api.route("/api/fedhub/connections")
@admin_view("federation_hub")
def get_connections():
    return _proxy("GET", "/getActiveConnections")


@federation_hub_api.route("/api/fedhub/connections/<connection_id>", methods=["DELETE"])
@roles_required("administrator")
def disconnect_connection(connection_id):
    return _proxy("DELETE", f"/disconnectFederate/{fp.seg(connection_id)}")


@federation_hub_api.route("/api/fedhub/connections/groups", methods=["POST"])
@roles_required("administrator")
def update_connection_groups():
    return _proxy("POST", "/updateConnectionGroupSets", json=request.json)


@federation_hub_api.route("/api/fedhub/metrics")
@admin_view("federation_hub")
def get_metrics():
    try:
        broker = _fedhub_request("GET", "/getBrokerMetrics")
        glob = _fedhub_request("GET", "/getBrokerGlobalMetrics")
    except requests.exceptions.ConnectionError:
        return jsonify({"success": False, "error": gettext("Federation Hub is not running")}), 503
    except requests.exceptions.Timeout:
        return jsonify({"success": False, "error": gettext("Federation Hub timed out")}), 504

    if broker.status_code >= 400 or glob.status_code >= 400:
        return jsonify({"success": False, "error": gettext("Failed to fetch broker metrics")}), 502

    return jsonify({"broker": broker.json(), "global": glob.json()})


@federation_hub_api.route("/api/fedhub/config")
@admin_view("federation_hub")
def get_broker_config():
    try:
        r = _fedhub_request("GET", "/getBrokerConfig")
    except requests.exceptions.ConnectionError:
        return jsonify({"success": False, "error": gettext("Federation Hub is not running")}), 503
    except requests.exceptions.Timeout:
        return jsonify({"success": False, "error": gettext("Federation Hub timed out")}), 504

    if r.status_code >= 400:
        return (r.text, r.status_code)

    config = r.json()
    for field in _REDACTED_CONFIG_FIELDS:
        if field in config:
            config[field] = None

    return jsonify(config)


@federation_hub_api.route("/api/fedhub/broker/restart", methods=["POST"])
@roles_required("administrator")
def restart_broker():
    # Federation Hub itself exposes this as a GET (it's their route, not ours)
    return _proxy("GET", "/restartBroker")


@federation_hub_api.route("/api/fedhub/bridge")
@admin_view("federation_hub")
def get_bridge_status():
    """Whether Raven's Federation Hub bridge (fedhub_bridge.service) is running."""
    from raven import fedhub_bridge_control

    try:
        running = fedhub_bridge_control.bridge_running(app.config)
    except Exception as e:
        logger.error(f"Failed to check the Federation Hub bridge: {e}")
        return jsonify({"success": False, "error": gettext("Couldn't reach RabbitMQ to check the bridge")}), 503
    # can_start: the restart button works even when the bridge isn't running
    return jsonify({"running": running, "can_start": fedhub_bridge_control.restart_trigger_path() is not None})


@federation_hub_api.route("/api/fedhub/bridge/restart", methods=["POST"])
@roles_required("administrator")
def restart_bridge():
    """Restarts the bridge: through systemd when the updater installed the restart trigger
    (works even when the bridge has stopped), else by asking the bridge to exit."""
    from raven import fedhub_bridge_control

    trigger = fedhub_bridge_control.restart_trigger_path()
    if trigger:
        try:
            fedhub_bridge_control.trigger_restart(trigger, current_user.username)
            return jsonify({"success": True})
        except OSError as e:
            logger.error(f"Couldn't write the bridge restart trigger {trigger}: {e}")
            # Fall back to asking the bridge itself

    try:
        sent = fedhub_bridge_control.request_restart(app.config, current_user.username)
    except Exception as e:
        logger.error(f"Failed to ask the Federation Hub bridge to restart: {e}")
        return jsonify({"success": False, "error": gettext("Couldn't reach RabbitMQ to restart the bridge")}), 503
    if not sent:
        return (
            jsonify(
                {
                    "success": False,
                    "error": gettext(
                        "The bridge isn't running, so it can't restart itself. "
                        "On the server, run: sudo systemctl restart fedhub_bridge"
                    ),
                }
            ),
            409,
        )
    return jsonify({"success": True})


@federation_hub_api.route("/api/fedhub/plugins")
@admin_view("federation_hub")
def get_plugins():
    return _proxy("GET", "/getRegisteredPlugins")


@federation_hub_api.route("/api/fedhub/ca_groups")
@admin_view("federation_hub")
def get_ca_groups():
    return _proxy("GET", "/getKnownCaGroups")


# The native Federation Hub admin console (port 9100) requires this exact
# client cert for mTLS login -- there's no cert-free path into it (its
# built-in Keycloak/OAuth support is broken in this Federation Hub release).
# Serving it here means an admin only needs to be logged into Raven once to
# get the file, rather than having it handed around out-of-band.
#
# Where the .p12 and its import password live comes from config
# (RAVEN_FEDHUB_ADMIN_P12 / RAVEN_FEDHUB_ADMIN_P12_PASSWORD_FILE): new
# installs copy both somewhere the raven user can read, while legacy boxes
# keep the defaults pointing at Federation Hub's own files.
_LEGACY_PASSWORD_FILE_NAME = ".fedhub-cert-passwords"


def _read_admin_cert_password(path):
    """Return the admin .p12 import password from ``path``, or None.

    Two formats are accepted:
      * the legacy Federation Hub ``.fedhub-cert-passwords`` shell-env file
        (``CAPASS=...`` / ``PASS=...`` lines) -- the ``PASS=`` value is used;
      * a file holding only the password on a single line (stripped).
    """
    with open(path) as f:
        content = f.read()

    lines = [line.strip() for line in content.splitlines() if line.strip()]
    legacy = os.path.basename(path) == _LEGACY_PASSWORD_FILE_NAME or (
        len(lines) > 1 and any(line.startswith("PASS=") for line in lines)
    )
    if legacy:
        for line in lines:
            if line.startswith("PASS="):
                return line.split("=", 1)[1] or None
        return None

    return lines[0] if len(lines) == 1 else None


def _fedhub_cert_2fa_verified():
    verified_at = session.get("fedhub_cert_2fa_verified_at")
    return verified_at is not None and (time.time() - verified_at) < _FEDHUB_CERT_2FA_WINDOW_SECONDS


@federation_hub_api.route("/api/fedhub/admin_cert/verify_2fa", methods=["POST"])
@roles_required("administrator")
def verify_admin_cert_2fa():
    if not current_user.tf_primary_method or not current_user.tf_totp_secret:
        return (
            jsonify(
                {
                    "success": False,
                    "error": gettext(
                        "Two-factor authentication isn't set up on your account -- set it up under your profile first"
                    ),
                }
            ),
            400,
        )

    code = bleach.clean(request.json.get("code", "")) if request.json else ""
    if not code:
        return jsonify({"success": False, "error": gettext("Enter your 2FA code")}), 400

    # window is in seconds (not steps) here -- 30s of tolerance each way
    # covers ordinary clock drift between the server and the user's phone.
    valid = app.security.totp_factory.verify_totp(
        code, current_user.tf_totp_secret, current_user, window=30
    )
    if not valid:
        return jsonify({"success": False, "error": gettext("Invalid code")}), 401

    session["fedhub_cert_2fa_verified_at"] = time.time()
    return jsonify({"success": True})


def _audited(body, status=200, headers=None):
    """GETs that hand out the admin cert or its password aren't caught by the central admin
    action hook (it only logs state-changing methods), so they record their own row."""
    response = make_response(body, status, headers or {})
    record_admin_action(response)
    return response


@federation_hub_api.route("/api/fedhub/admin_cert")
@roles_required("administrator")
def get_admin_cert():
    if not _fedhub_cert_2fa_verified():
        return _audited(
            jsonify({"success": False, "error": gettext("2FA verification required")}), 403
        )

    try:
        with open(app.config.get("RAVEN_FEDHUB_ADMIN_P12"), "rb") as f:
            data = f.read()
    except OSError as e:
        logger.error(f"Failed to read Federation Hub admin cert: {e}")
        return _audited(
            jsonify({"success": False, "error": gettext("Admin certificate not found")}), 500
        )

    return _audited(
        data,
        200,
        {
            "Content-Type": "application/x-pkcs12",
            "Content-Disposition": "attachment; filename=fedhub-admin.p12",
        },
    )


@federation_hub_api.route("/api/fedhub/admin_cert/password")
@roles_required("administrator")
def get_admin_cert_password():
    if not _fedhub_cert_2fa_verified():
        return _audited(
            jsonify({"success": False, "error": gettext("2FA verification required")}), 403
        )

    try:
        password = _read_admin_cert_password(app.config.get("RAVEN_FEDHUB_ADMIN_P12_PASSWORD_FILE"))
        if password:
            return _audited(jsonify({"password": password}))
    except (OSError, TypeError, UnicodeDecodeError) as e:
        logger.error(f"Failed to read Federation Hub cert password file: {e}")

    return _audited(
        jsonify({"success": False, "error": gettext("Certificate password not found")}), 500
    )


@federation_hub_api.route("/api/fedhub/ca_self")
@roles_required("administrator")
def get_self_ca():
    # Hand this to a partner so they can add it as a trusted CA on their end
    # -- the other half of establishing federation trust in both directions.
    try:
        r = _fedhub_request("GET", "/getSelfCaFile")
    except requests.exceptions.ConnectionError:
        return jsonify({"success": False, "error": gettext("Federation Hub is not running")}), 503
    except requests.exceptions.Timeout:
        return jsonify({"success": False, "error": gettext("Federation Hub timed out")}), 504

    if r.status_code >= 400:
        return (r.text, r.status_code)

    return (
        r.content,
        200,
        {
            "Content-Type": "application/x-pem-file",
            "Content-Disposition": "attachment; filename=federation-hub-ca.pem",
        },
    )


@federation_hub_api.route("/api/fedhub/ca_groups", methods=["POST"])
@roles_required("administrator")
def add_ca_group():
    if "file" not in request.files:
        return jsonify({"success": False, "error": gettext("Please select a CA certificate file")}), 400

    file = request.files["file"]
    nickname = bleach.clean(request.form.get("nickname", ""))

    return _proxy(
        "POST",
        "/addNewGroupCa",
        files={"file": (file.filename, file.stream, file.mimetype)},
        data={"nickname": nickname},
    )


@federation_hub_api.route("/api/fedhub/ca_groups", methods=["PATCH"])
@roles_required("administrator")
def update_ca_group_nickname():
    return _proxy("POST", "/updateCaNickname", json=request.json)


@federation_hub_api.route("/api/fedhub/ca_groups/<uid>", methods=["DELETE"])
@roles_required("administrator")
def delete_ca_group(uid):
    """Removes a trusted CA (the native console's delete). Refuses this hub's own CA, and a CA
    the active policy still uses unless ?force=1 (G11: the nodes would dangle)."""
    client = _client()
    force = fp.parse_bool(request.args.get("force"), False)
    try:
        with fp.policy_lock():
            own = fp.own_ca(client.known_cas())
            if own and own.get("uid") == uid:
                raise fp.PartnerError(
                    "own_ca",
                    gettext("That is this hub's own CA. Removing it would cut off every connection"),
                    400,
                )
            users = fp.ca_users(client.active_policy(), uid)
            if users and not force:
                raise fp.PartnerError(
                    "ca_in_use",
                    gettext(
                        "The active policy still uses this CA (%(names)s). Remove those partners "
                        "or nodes first",
                        names=", ".join(str(u) for u in users),
                    ),
                    409,
                    nodes=users,
                )
            client.delete_ca(uid)
    except fp.PartnerError as e:
        return _partner_error(e)
    return jsonify({"success": True})


@federation_hub_api.route("/api/fedhub/federations")
@admin_view("federation_hub")
def get_federations():
    return _proxy("GET", "/federations")


@federation_hub_api.route("/api/fedhub/federations/<name>")
@admin_view("federation_hub")
def get_federation(name):
    return _proxy("GET", f"/federation/{fp.seg(name)}")


@federation_hub_api.route("/api/fedhub/federations/<name>/graph")
@admin_view("federation_hub")
def get_federation_graph(name):
    return _proxy("GET", f"/graphAsJson/{fp.seg(name)}")


@federation_hub_api.route("/api/fedhub/federations/<name>/activate", methods=["POST"])
@roles_required("administrator")
def activate_federation_policy(name):
    """Makes a stored policy the active one, through the same locked save/activate/confirm
    path as partner changes: rolled back to the previous active policy on failure, and refused
    if the policy would cut off Raven's own bridge unless ?force_without_own_ca=1."""
    client = _client()
    force = fp.parse_bool(request.args.get("force_without_own_ca"), False)
    try:
        with fp.policy_lock():
            own = fp.own_ca(client.known_cas())
            stored = client.json("GET", f"/federation/{fp.seg(name)}", gettext("read the policy"))
            if not isinstance(stored, dict) or not isinstance(stored.get("policy"), dict):
                raise fp.PartnerError("not_found", gettext("No stored policy with that name"), 404)
            if own and not force and not fp.own_node_enabled(stored, own["uid"]):
                raise fp.PartnerError(
                    "own_ca_missing_from_policy",
                    gettext(
                        "This policy doesn't include this hub's own CA (or it's disabled), so "
                        "Raven's own connection to the hub would be refused once it's active. "
                        "Use Repair after activating, or fix the policy first"
                    ),
                    400,
                )
            previous = client.active_policy()
            fp.apply_policy(client, stored, previous, logger, own_uid=own["uid"] if own else None)
    except fp.PartnerError as e:
        return _partner_error(e)
    return jsonify({"success": True, "activated": True, "name": name})


@federation_hub_api.route("/api/fedhub/federations/<name>/policy", methods=["DELETE"])
@roles_required("administrator")
def delete_federation_policy(name):
    return _proxy("DELETE", f"/deleteFederationPolicy/{fp.seg(name)}")


@federation_hub_api.route("/api/fedhub/policy")
@admin_view("federation_hub")
def get_active_policy():
    return _proxy("GET", "/getActivePolicy")


@federation_hub_api.route("/api/fedhub/policy", methods=["POST"])
@roles_required("administrator")
def save_policy():
    """Saves a whole policy; with ?activate=1 also makes it the active one (the advanced
    editor's "Save & apply" -- a save alone isn't enforced by the broker)."""
    if not fp.parse_bool(request.args.get("activate"), False):
        # Saving the active policy's name also rewrites the file the hub loads at its next start
        return _proxy_routed_save("/saveFederationPolicy")

    body = request.get_json(silent=True)
    if not isinstance(body, dict) or not body.get("name"):
        return _partner_error(
            fp.PartnerError("invalid_policy", gettext("The policy needs a name"))
        )
    client = _client()
    try:
        if not isinstance(body.get("policy"), dict):
            raise fp.PartnerError("invalid_policy", gettext("The policy has no graph"))
        force = fp.parse_bool(request.args.get("force_without_own_ca"), False)
        with fp.policy_lock():
            own = fp.own_ca(client.known_cas())
            previous = client.active_policy()
            if own and not force and not fp.own_node_enabled(body, own["uid"]):
                raise fp.PartnerError(
                    "own_ca_missing_from_policy",
                    gettext(
                        "This policy doesn't include this hub's own CA, so Raven's own connection "
                        "to the hub would be refused once it's active. Add it, or apply anyway"
                    ),
                    400,
                )
            fp.apply_policy(client, body, previous, logger, own_uid=own["uid"] if own else None)
    except fp.PartnerError as e:
        return _partner_error(e)
    return jsonify({"success": True, "activated": True, "name": body["name"]})


@federation_hub_api.route("/api/fedhub/policy/core", methods=["POST"])
@roles_required("administrator")
def save_core_policy():
    # Saving the active policy's graph changes what the hub enforces at once
    # (FederationHubPolicyManagerImpl.saveCorePolicyFile), so Users routing has to be in it
    return _proxy_routed_save("/saveFederationCorePolicy")


def _proxy_routed_save(path):
    """Passes a policy save through to the hub with its share rules set as Users routing
    needs them (fedhub_routing.enforce_current), under the policy lock."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or not isinstance(body.get("policy"), dict):
        return _proxy("POST", path, json=request.json)
    try:
        with fp.policy_lock():
            own = fp.own_ca(_client().known_cas())
            if own:
                body, _ = routing.enforce_current(body, own["uid"])
            return _proxy("POST", path, json=body)
    except fp.PartnerError as e:
        return _partner_error(e)


@federation_hub_api.route("/api/fedhub/policy/view", methods=["POST"])
@roles_required("administrator")
def save_view_policy():
    return _proxy("POST", "/saveFederationViewPolicy", json=request.json)


@federation_hub_api.route("/api/fedhub/policy/plugins", methods=["POST"])
@roles_required("administrator")
def save_plugins_policy():
    return _proxy("POST", "/saveFederationPluginsPolicy", json=request.json)


# --- Partners: the guided Federation Hub page (raven/fedhub_partners.py) ----------------
#
# Every mutating partner route reads the active policy, changes it, saves AND activates it,
# re-reads it to confirm, and undoes its own changes if any step fails. A module-level lock
# (fp.policy_lock) keeps two admins from interleaving those read-modify-write cycles.

_BROKER_CONFIG_CACHE = {"at": 0.0, "value": None}
_BROKER_CONFIG_TTL_SECONDS = 60


def _client():
    # Looks _fedhub_request up at call time so tests can swap in a fake hub
    return fp.HubClient(lambda method, path, **kwargs: _fedhub_request(method, path, **kwargs))


def _partner_error(e):
    return jsonify(e.to_json()), e.status


def _api_host():
    return urlparse(app.config.get("RAVEN_FEDHUB_API_ADDRESS") or "").hostname


def _is_loopback(host):
    if not host or host == "localhost":
        return True
    try:
        import ipaddress

        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _broker_host():
    """The name partners dial: it must be the name in the broker's server cert (G8), which is
    what Raven's own bridge dials too."""
    configured = (app.config.get("RAVEN_FEDHUB_HOST") or "").strip()
    if configured:
        return configured
    broker = (app.config.get("RAVEN_FEDHUB_BROKER_ADDRESS") or "").strip()
    if broker:
        host = urlparse(f"//{broker}").hostname
        if host and not _is_loopback(host):
            return host
    return _api_host()


def _native_url():
    host = _api_host()
    if _is_loopback(host):
        host = (app.config.get("RAVEN_FEDHUB_HOST") or "").strip() or _broker_host() or host
    return f"https://{host}:9100" if host else None


def _bridge_service_state():
    """systemctl is-active fedhub_bridge, unprivileged and read-only; "unknown" if that fails."""
    try:
        result = subprocess.run(
            ["systemctl", "is-active", "fedhub_bridge"], capture_output=True, text=True, timeout=2
        )
        return (result.stdout or "").strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _broker_config(client):
    """getBrokerConfig, cached briefly (the overview is polled). Only non-secret fields are
    kept."""
    now = time.time()
    if _BROKER_CONFIG_CACHE["value"] is None or now - _BROKER_CONFIG_CACHE["at"] > _BROKER_CONFIG_TTL_SECONDS:
        config = client.broker_config()
        _BROKER_CONFIG_CACHE["value"] = {"id": config.get("id"), "v2Port": config.get("v2Port")}
        _BROKER_CONFIG_CACHE["at"] = now
    return _BROKER_CONFIG_CACHE["value"]


def _v2_port(client):
    try:
        return int(_broker_config(client).get("v2Port") or fp.DEFAULT_V2_PORT)
    except (fp.PartnerError, TypeError, ValueError):
        return fp.DEFAULT_V2_PORT


def _optional(fn, default):
    try:
        return fn()
    except fp.PartnerError:
        return default


def _bridge_uid():
    return app.config.get("RAVEN_FEDHUB_FEDERATE_UID") or "raven-federate"


def _require_own(known):
    own = fp.own_ca(known)
    if not own:
        raise fp.PartnerError(
            "own_ca_unknown",
            gettext("Federation Hub doesn't report its own CA. Check the hub's installation"),
            502,
        )
    return own


def _require_policy(client):
    policy = client.active_policy()
    if not policy:
        raise fp.PartnerError(
            "no_active_policy", gettext("Federation Hub has no active federation policy"), 404
        )
    return policy


def _partner_view(client, policy, known, partner_id):
    own = _require_own(known)
    connections = _optional(client.connections, [])
    metrics = _optional(client.metrics, {})
    partners, _, _ = fp.build_partners(policy, own["uid"], known, connections, metrics, _bridge_uid())
    for partner in partners:
        if partner["id"] == partner_id:
            routing.annotate_partners([partner], policy, own["uid"])
            return partner, connections
    raise fp.PartnerError(
        "not_found", gettext("That partner isn't in the active federation policy"), 404
    )


def _entry_owning_node(policy, own_uid, node):
    for entry in fp.partner_entries(policy, own_uid):
        if node in (entry["ca_node"], entry["outgoing"]):
            return entry
    return None


def _check_outgoing_free(policy, own_uid, host, port, except_node=None):
    existing = fp.outgoing_to(policy, host, port)
    if existing is not None and existing is not except_node:
        entry = _entry_owning_node(policy, own_uid, existing)
        raise fp.PartnerError(
            "outgoing_exists",
            gettext("This hub already connects to %(host)s:%(port)s", host=host, port=port),
            409,
            existing_partner_id=entry["id"] if entry else None,
        )


def _check_not_dialing_us(client, ca_uid):
    """G6: if the partner already connects to us we must not dial it as well."""
    if not ca_uid:
        return
    for conn in _optional(client.connections, []):
        if ca_uid in (conn.get("groupIdentities") or []):
            raise fp.PartnerError(
                "they_already_dial",
                gettext(
                    "That server is already connected to us, so we mustn't connect to it as well. "
                    "Choose \"They connect to us\""
                ),
                409,
            )


@federation_hub_api.route("/api/fedhub/overview")
@admin_view("federation_hub")
def get_overview():
    client = _client()
    hub = {
        "reachable": False,
        "active_policy": None,
        "broker_id": None,
        "v2_port": fp.DEFAULT_V2_PORT,
        "host": _broker_host(),
    }
    own_out = {"uid": None, "sha256": None, "subject": None, "nickname": None, "connected": False}
    bridge = {
        "enabled": bool(app.config.get("RAVEN_FEDHUB_FEDERATE_ENABLE")),
        "service_state": _bridge_service_state(),
    }
    body = {
        "hub": hub,
        "own": own_out,
        "bridge": bridge,
        "partners": [],
        "unattributed_connections": [],
        "problems": [],
    }
    try:
        known = client.known_cas()
        hub["reachable"] = True
        policy = client.active_policy()
    except fp.HubUnavailable as e:
        body["problems"].append("hub_unreachable")
        body["error"] = e.message
        return jsonify(body)
    except fp.PartnerError as e:
        body["problems"].append("hub_error")
        body["error"] = e.message
        return jsonify(body)

    connections = _optional(client.connections, [])
    metrics = _optional(client.metrics, {})
    config = _optional(lambda: _broker_config(client), {}) or {}
    hub["broker_id"] = config.get("id")
    try:
        hub["v2_port"] = int(config.get("v2Port") or fp.DEFAULT_V2_PORT)
    except (TypeError, ValueError):
        pass
    hub["active_policy"] = policy.get("name") if policy else None

    own = fp.own_ca(known)
    own_uid = own["uid"] if own else None
    if own:
        own_out.update(
            uid=own_uid,
            sha256=(own.get("alias") or "").lower() or None,
            subject=own.get("subject"),
            nickname=own.get("nickname"),
        )
    else:
        body["problems"].append("own_ca_unknown")
    if not policy:
        body["problems"].append("no_active_policy")
    if own and (not policy or not fp.own_node_enabled(policy, own_uid)):
        body["problems"].append("own_ca_missing")

    partners, bridge_conns, rest = fp.build_partners(
        policy or {}, own_uid, known, connections, metrics, _bridge_uid()
    )
    own_out["connected"] = bool(bridge_conns)
    if bridge["enabled"] and not bridge_conns:
        body["problems"].append("bridge_not_connected")
    body["partners"] = routing.annotate_partners(partners, policy, own_uid)
    body["unattributed_connections"] = rest
    return jsonify(body)


def _read_upload(field):
    storage = request.files.get(field)
    if storage is None:
        return None
    return storage.read(fp.MAX_CA_BYTES + 1)


@federation_hub_api.route("/api/fedhub/partners", methods=["POST"])
@roles_required("administrator")
def create_partner():
    client = _client()
    try:
        form = request.form
        name = fp.validate_name(form.get("name"))
        kind = fp.validate_kind(form.get("kind"))
        direction = fp.validate_direction(form.get("direction"))
        host = port = None
        if direction == "we_dial":
            host = fp.validate_host(form.get("host"))
            port = fp.validate_port(form.get("port") or fp.DEFAULT_V2_PORT)
        interconnected = fp.parse_bool(form.get("interconnected"), False)
        share = fp.validate_filter(form.get("share"), gettext("what to share"))
        receive = fp.validate_filter(form.get("receive"), gettext("what to receive"))
        data = _read_upload("ca_file")
        ca_info = fp.parse_ca_file(data) if data is not None else None
        ca_uid_param = (form.get("ca_uid") or "").strip() or None
        if ca_info is None and not ca_uid_param:
            raise fp.PartnerError(
                "invalid_ca", gettext("Choose the other server's CA certificate file")
            )

        with fp.policy_lock():
            known = client.known_cas()
            own = _require_own(known)
            previous, policy = fp.policy_to_change(client)

            if ca_info is not None:
                existing = fp.find_ca(known, sha256=ca_info["sha256"])
            else:
                existing = fp.find_ca(known, uid=ca_uid_param)
                if existing is None:
                    raise fp.PartnerError(
                        "ca_not_found", gettext("That CA isn't trusted by the hub yet"), 404
                    )
            if existing is not None and existing.get("uid") == own["uid"]:
                raise fp.PartnerError(
                    "own_ca",
                    gettext("That is this hub's own CA. Upload the other server's CA instead"),
                    409,
                )
            if existing is not None:
                entry = fp.find_entry(policy, own["uid"], existing["uid"])
                if entry is not None:
                    raise fp.PartnerError(
                        "ca_exists",
                        gettext("A server with this CA is already connected"),
                        409,
                        existing_partner_id=entry["id"],
                    )
            if direction == "we_dial":
                _check_outgoing_free(policy, own["uid"], host, port)
                _check_not_dialing_us(client, existing["uid"] if existing else None)

            ca_added = False
            renamed_from = None
            if existing is None:
                client.add_ca(ca_info["pem"], name)
                ca_added = True
                known = client.known_cas()
                existing = fp.find_ca(known, sha256=ca_info["sha256"])
                if existing is None:
                    raise fp.PartnerError(
                        "ca_not_added",
                        gettext("Federation Hub didn't keep the CA certificate. Nothing was changed"),
                        502,
                    )
            elif existing.get("nickname") != name:
                try:
                    client.rename_ca(existing, name)
                    renamed_from = existing
                    existing = dict(existing, nickname=name)
                    known = [existing if ca.get("uid") == existing["uid"] else ca for ca in known]
                except fp.PartnerError as e:
                    logger.warning(f"Federation Hub: couldn't rename CA: {e.message}")

            # Routes left behind under this id (the partner was removed outside Raven) would
            # list users the new partner's share filter doesn't route, and would make the
            # policy write below route it
            _drop_routes(existing["uid"])
            try:
                new_policy, partner_id = fp.add_partner(
                    policy,
                    own,
                    name=name,
                    kind=kind,
                    direction=direction,
                    ca_uid=existing["uid"],
                    host=host,
                    port=port,
                    interconnected=interconnected,
                    share=share,
                    receive=receive,
                    expires=ca_info["not_after"] if ca_info else None,
                )
                active = fp.apply_policy(client, new_policy, previous, logger, own_uid=own["uid"])
            except fp.PartnerError as e:
                if ca_added and e.undo_safe and fp.stored_policy_uses_ca(client, existing["uid"]):
                    # e.g. a save that timed out on the hub's side but was still written
                    raise fp.partially_applied(e) from e
                if ca_added and e.undo_safe:
                    try:
                        client.delete_ca(existing["uid"])
                    except fp.PartnerError as rollback:
                        logger.error(f"Federation Hub: couldn't remove the CA again: {rollback.message}")
                        e.extra["rollback_failed"] = True
                if renamed_from is not None and e.undo_safe:
                    try:
                        client.rename_ca(renamed_from, renamed_from.get("nickname"))
                    except fp.PartnerError as rollback:
                        logger.error(f"Federation Hub: couldn't restore CA nickname: {rollback.message}")
                raise

            partner, _ = _partner_view(client, active, known, partner_id)
    except fp.PartnerError as e:
        return _partner_error(e)
    return jsonify(partner), 201


def _patch_changes(data):
    changes = {}
    if "name" in data:
        changes["name"] = fp.validate_name(data["name"])
    if "kind" in data:
        changes["kind"] = fp.validate_kind(data["kind"])
    if "direction" in data:
        changes["direction"] = fp.validate_direction(data["direction"])
    if "enabled" in data:
        changes["enabled"] = fp.parse_bool(data["enabled"])
    if "interconnected" in data:
        changes["interconnected"] = fp.parse_bool(data["interconnected"])
    if "host" in data:
        changes["host"] = fp.validate_host(data["host"])
    if "port" in data:
        changes["port"] = fp.validate_port(data["port"])
    if "share" in data:
        changes["share"] = fp.validate_filter(data["share"], gettext("what to share"))
    if "receive" in data:
        changes["receive"] = fp.validate_filter(data["receive"], gettext("what to receive"))
    return changes


@federation_hub_api.route("/api/fedhub/partners/<path:partner_id>", methods=["PATCH"])
@roles_required("administrator")
def update_partner(partner_id):
    client = _client()
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise fp.PartnerError("invalid_request", gettext("Send the changes as a JSON object"))
        changes = _patch_changes(data)
        if not changes:
            raise fp.PartnerError("nothing_to_change", gettext("Nothing to change"))

        with fp.policy_lock():
            known = client.known_cas()
            own = _require_own(known)
            previous = _require_policy(client)
            entry = fp.find_entry(previous, own["uid"], partner_id)
            if entry is None:
                raise fp.PartnerError(
                    "not_found", gettext("That partner isn't in the active federation policy"), 404
                )

            dials = entry["outgoing"] is not None
            will_dial = changes.get("direction", "we_dial" if dials else "they_dial") == "we_dial"
            if will_dial and ("host" in changes or "port" in changes or not dials):
                config = (entry["outgoing"] or {}).get("config") or {}
                host = changes.get("host", config.get("host"))
                port = changes.get("port", config.get("port") or fp.DEFAULT_V2_PORT)
                if not host:
                    raise fp.PartnerError(
                        "invalid_host", gettext("Enter the other server's address and port")
                    )
                changes.setdefault("host", host)
                changes.setdefault("port", port)
                _check_outgoing_free(previous, own["uid"], host, port, except_node=entry["outgoing"])
            if will_dial and not dials:
                _check_not_dialing_us(client, entry["ca_uid"])

            renamed = None
            if "name" in changes and entry["ca_uid"]:
                ca = fp.find_ca(known, uid=entry["ca_uid"])
                if ca and ca.get("nickname") != changes["name"]:
                    client.rename_ca(ca, changes["name"])
                    renamed = ca
                    known = [dict(c, nickname=changes["name"]) if c is ca else c for c in known]
            try:
                new_policy, new_id = fp.update_partner(previous, own, partner_id, changes)
                # Users routing wins over a share filter saved in the editor, and follows the
                # partner to its new id (a direction switch can change it)
                has_routes = bool(routing.routed_user_ids(partner_id) or routing.routed_user_ids(new_id))
                new_policy, _ = routing.apply_routes_to_policy(
                    new_policy, own["uid"], new_id, has_routes, previous_id=partner_id
                )
                if new_id != partner_id:
                    routing.rename_partner_routes(partner_id, new_id)
                active = fp.apply_policy(client, new_policy, previous, logger, own_uid=own["uid"])
                _commit_routes(None, strict=True, client=client, previous=previous, own_uid=own["uid"])
            except fp.PartnerError as e:
                db.session.rollback()
                if renamed is not None and e.undo_safe:
                    try:
                        client.rename_ca(renamed, renamed.get("nickname"))
                    except fp.PartnerError as rollback:
                        logger.error(f"Federation Hub: couldn't restore CA nickname: {rollback.message}")
                raise
            partner, _ = _partner_view(client, active, known, new_id)
    except fp.PartnerError as e:
        return _partner_error(e)
    if new_id != partner_id:
        _move_live_routes(partner_id, new_id)
    return jsonify(partner)


def _move_live_routes(old_id, new_id):
    """After a partner's id changed (its routes and route group now go by the new id's
    token): moves its routed users' connected devices from the old route group key to the
    new one, and tells the bridge. Best effort, like unbind_route/bind_route."""
    try:
        users = routing.routed_user_ids(new_id)
    except Exception as e:  # noqa: BLE001 -- the change is saved; devices rebind on reconnect
        db.session.rollback()
        logger.warning(f"Federation Hub: couldn't read the routes of {new_id} to rebind its devices: {e}")
        users = []
    if users:
        routing.unbind_route(users, old_id)
        routing.bind_route(users, new_id)
    _notify_bridge_routes_changed()


def _notify_bridge_routes_changed():
    """Asks the bridge to drop its cached routes now, so it doesn't keep tagging or delivering
    by the old ones for up to a minute. Never raises."""
    from raven import fedhub_bridge_control

    try:
        fedhub_bridge_control.notify_routes_changed(app.config)
    except Exception as e:  # noqa: BLE001 -- the bridge catches up when its caches expire
        logger.warning(f"Federation Hub: couldn't tell the bridge the user routes changed: {e}")


@federation_hub_api.route("/api/fedhub/partners/<path:partner_id>", methods=["DELETE"])
@roles_required("administrator")
def delete_partner(partner_id):
    client = _client()
    try:
        keep_ca = fp.parse_bool(request.args.get("keep_ca"), False)
        with fp.policy_lock():
            known = client.known_cas()
            own = _require_own(known)
            previous = _require_policy(client)
            new_policy, ca_uid = fp.remove_partner(previous, own["uid"], partner_id)
            # Policy first, CA second (G11): deleting a CA that's still in the active policy
            # leaves dangling nodes, and deleting it restarts the hub's v2 server anyway
            fp.apply_policy(client, new_policy, previous, logger, own_uid=own["uid"])
            # The partner's nodes and rules are gone, so its routes are just dropped
            _drop_routes(partner_id)

            body = {"success": True, "id": partner_id, "ca_removed": False}
            unlinked = fp.unlinked_outgoing(new_policy)
            removable = ca_uid and not keep_ca and fp.find_ca(known, uid=ca_uid) and ca_uid != own["uid"]
            if not removable:
                pass  # nothing to remove, or the admin asked to keep it
            elif fp.ca_referenced(new_policy, ca_uid):
                body["warning"] = gettext(
                    "The server was removed. Its CA was kept because the active policy still uses it"
                )
            elif unlinked:
                body["warning"] = gettext(
                    "The server was removed. Its CA was kept because the outgoing connection "
                    "%(names)s may need it to verify the other side; remove it under Advanced > "
                    "Certificates if you're sure it doesn't",
                    names=", ".join(fp._display(e) for e in unlinked),
                )
            else:
                try:
                    stored = client.stored_policies()
                    users = [
                        p.get("name")
                        for p in stored
                        if isinstance(p, dict)
                        and p.get("name") != new_policy.get("name")
                        and fp.ca_referenced(p, ca_uid)
                    ]
                except fp.PartnerError:
                    users = None
                if users is None:
                    body["warning"] = gettext(
                        "The server was removed, but its CA was kept because the stored policies "
                        "couldn't be checked"
                    )
                elif users:
                    body["warning"] = gettext(
                        "The server was removed. Its CA was kept because the policy %(names)s "
                        "still uses it",
                        names=", ".join(str(u) for u in users),
                    )
                else:
                    try:
                        client.delete_ca(ca_uid)
                        body["ca_removed"] = True
                    except fp.PartnerError as e:
                        body["warning"] = gettext(
                            "The server was removed, but its CA couldn't be: %(error)s",
                            error=e.message,
                        )
    except fp.PartnerError as e:
        return _partner_error(e)
    return jsonify(body)


# --- Users routing: local users routed to chosen partners (raven/fedhub_routing.py) ----------


def _commit_routes(stage, strict=False, client=None, previous=None, own_uid=None):
    """Runs ``stage`` (staging route changes) and commits.

    Not ``strict``: a failure is only logged (cleanup after a change that already happened).
    ``strict``: a failure raises, after putting back ``previous`` -- the policy the hub had
    before -- when given, so the hub and the database still agree."""
    try:
        if stage is not None:
            stage()
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        logger.error(f"Federation Hub: couldn't save user routes: {e}")
        logger.debug(traceback.format_exc())
        if not strict:
            return
        if previous is not None:
            try:
                fp.apply_policy(client, previous, None, logger, own_uid=own_uid, enforce_routes=False)
            except fp.PartnerError as restore:
                logger.error(f"Federation Hub: couldn't put the previous policy back: {restore.message}")
                raise fp.PartnerError(
                    "routes_not_saved",
                    gettext(
                        "The user routes couldn't be saved and Federation Hub may already be using "
                        "the new ones. Open Federation Hub > Users routing and save this server's "
                        "users again, or use Repair"
                    ),
                    500,
                ).with_undo(False) from e
        raise fp.PartnerError(
            "routes_not_saved", gettext("The user routes couldn't be saved. Nothing was changed"), 500
        ) from e


def _drop_routes(partner_id):
    """Forgets a partner's routes and route group (after the partner left the policy), and
    unbinds its routed users' connected devices: the same id, added again later, has the
    same route token."""
    try:
        dropped = routing.routed_user_ids(partner_id)
    except Exception:  # noqa: BLE001 -- _commit_routes logs the same failure
        db.session.rollback()
        dropped = []
    _commit_routes(lambda: routing.delete_partner_routes(partner_id))
    routing.unbind_route(dropped, partner_id)
    if dropped:
        _notify_bridge_routes_changed()


def _routable_users_query():
    """Local accounts that can be routed: not the federation service account, and not the
    accounts federated users are filed under (they have a federated device)."""
    import sqlalchemy

    from raven.models.EUD import EUD
    from raven.models.user import User

    query = db.session.query(User)
    system = app.config.get("RAVEN_FEDHUB_FEDERATE_USERNAME")
    if system:
        query = query.filter(User.username != system)
    federated = sqlalchemy.exists().where(EUD.user_id == User.id, EUD.federated_from.isnot(None))
    return query.filter(~federated).order_by(User.username)


def _user_routes_body(partners):
    """GET /api/fedhub/user_routes's body for the partners in the active policy."""
    routes = routing.routes_by_user()
    users = [
        {
            "id": user.id,
            "username": user.username,
            "active": bool(user.active),
            "partners": routes.get(user.id, []),
        }
        for user in _routable_users_query().all()
    ]
    known = {p["id"] for p in partners}
    orphans = sorted({pid for pids in routes.values() for pid in pids if pid not in known})
    return {
        "partners": [
            {
                "id": p["id"],
                "name": p.get("name"),
                "enabled": bool(p.get("enabled")),
                "status": p.get("status"),
                "kind": p.get("kind"),
                "share": p.get("share"),
                "receive": p.get("receive"),
            }
            for p in partners
        ],
        "users": users,
        "orphans": orphans,
    }


def _policy_partners(client, policy, known):
    own = fp.own_ca(known)
    partners, _, _ = fp.build_partners(
        policy or {},
        own["uid"] if own else None,
        known,
        _optional(client.connections, []),
        _optional(client.metrics, {}),
        _bridge_uid(),
    )
    return partners


@federation_hub_api.route("/api/fedhub/user_routes")
@admin_view("federation_hub")
def get_user_routes():
    client = _client()
    error = None
    try:
        known = client.known_cas()
        policy = client.active_policy()
        partners = _policy_partners(client, policy, known)
    except fp.PartnerError as e:
        # Users and their routes still show; every route reads as an orphan until the hub answers
        error, partners = e.message, None
    body = _user_routes_body(partners or [])
    if error is not None:
        body["orphans"] = []
        body["error"] = error
    return jsonify(body)


def _requested_user_ids(data):
    ids = data.get("user_ids") if isinstance(data, dict) else None
    if not isinstance(ids, list) or any(isinstance(i, bool) or not isinstance(i, int) for i in ids):
        raise fp.PartnerError(
            "invalid_request", gettext("Send the routed users as {\"user_ids\": [user id, ...]}")
        )
    ids = sorted(set(ids))
    if ids:
        from raven.models.user import User

        allowed = {
            uid
            for (uid,) in _routable_users_query()
            .filter(User.id.in_(ids))
            .with_entities(User.id)
        }
        unknown = [i for i in ids if i not in allowed]
        if unknown:
            raise fp.PartnerError(
                "unknown_user",
                gettext("These users can't be routed: %(ids)s", ids=", ".join(str(i) for i in unknown)),
                400,
                user_ids=unknown,
            )
    return ids


def release_unrouted_partners(partner_ids):
    """Re-applies Users routing to the hub policy after a deleted user was the last routed
    user of ``partner_ids`` (see fedhub_routing.forget_user; the routes are already gone from
    the database). Those partners keep their routed share with ROUTED_MARKER blocked
    (fedhub_routing.enforce_routing), so they get nothing, not even events the bridge still
    tags by the old routes. Never raises: with the hub down it's logged, and their routed
    share stays as it was (it only lets through events tagged for them)."""
    if not partner_ids:
        return
    try:
        client = _client()
        with fp.policy_lock():
            known = client.known_cas()
            own = _require_own(known)
            previous = _require_policy(client)
            # The routes as they are now (someone may have routed users to them since)
            policy, changed = routing.enforce_current(previous, own["uid"])
            if changed:
                fp.apply_policy(client, policy, previous, logger, own_uid=own["uid"])
    except Exception as e:  # noqa: BLE001 -- the user is deleted whatever the hub says
        message = e.message if isinstance(e, fp.PartnerError) else str(e)
        logger.error(
            f"Federation Hub: couldn't update the share setting of {', '.join(partner_ids)} "
            f"after its last routed user was deleted: {message}"
        )
        logger.debug(traceback.format_exc())


@federation_hub_api.route("/api/fedhub/user_routes/<path:partner_id>", methods=["PUT"])
@roles_required("administrator")
def update_user_routes(partner_id):
    client = _client()
    removed = added = []
    try:
        user_ids = _requested_user_ids(request.get_json(silent=True))
        with fp.policy_lock():
            before = set(routing.routed_user_ids(partner_id))
            removed = sorted(before - set(user_ids))
            added = sorted(set(user_ids) - before)
            known = client.known_cas()
            own = _require_own(known)
            previous = _require_policy(client)
            if fp.find_entry(previous, own["uid"], partner_id) is None:
                if user_ids:
                    raise fp.PartnerError(
                        "not_found", gettext("That partner isn't in the active federation policy"), 404
                    )
                # An orphan (the partner was removed outside Raven): just forget its routes
                _commit_routes(lambda: routing.delete_partner_routes(partner_id), strict=True)
                active = previous
            else:
                try:
                    new_policy, changed = routing.apply_routes_to_policy(
                        previous, own["uid"], partner_id, bool(user_ids)
                    )
                    routing.set_partner_routes(partner_id, user_ids)
                    active = (
                        fp.apply_policy(client, new_policy, previous, logger, own_uid=own["uid"])
                        if changed
                        else previous
                    )
                except fp.PartnerError:
                    db.session.rollback()
                    raise
                _commit_routes(
                    None,
                    strict=True,
                    client=client,
                    previous=previous if changed else None,
                    own_uid=own["uid"],
                )
            body = _user_routes_body(_policy_partners(client, active, known))
    except fp.PartnerError as e:
        db.session.rollback()
        return _partner_error(e)
    # Users taken off stop getting the partner's data now, and users added start getting it
    # now, not at their devices' next reconnect
    routing.unbind_route(removed, partner_id)
    routing.bind_route(added, partner_id)
    _notify_bridge_routes_changed()
    return jsonify(body)


@federation_hub_api.route("/api/fedhub/partners/<path:partner_id>/check")
@roles_required("administrator")
def check_partner(partner_id):
    client = _client()
    try:
        known = client.known_cas()
        own = _require_own(known)
        policy = _require_policy(client)
        partner, connections = _partner_view(client, policy, known, partner_id)
        entry = fp.find_entry(policy, own["uid"], partner_id)
        checks = fp.build_checks(
            entry,
            partner,
            policy,
            own["uid"],
            known,
            connections,
            resolver=fp.resolve,
            connector=fp.tcp_connect,
        )
        if routing.ROUTING_DRIFT in partner["problems"]:
            checks.append(_routing_drift_check())
    except fp.PartnerError as e:
        return _partner_error(e)
    return jsonify(checks)


def _routing_drift_check():
    return {
        "code": routing.ROUTING_DRIFT,
        "ok": False,
        "level": "warning",
        "title": gettext("Users routing is applied"),
        "detail": gettext(
            "This server's share setting was changed outside Users routing (for example in the "
            "Federation Hub's own console), so routed users' data may go to the wrong servers"
        ),
        "fix": gettext("Open Users routing and save this server's users again, or use Repair"),
    }


@federation_hub_api.route("/api/fedhub/partners/<path:partner_id>/reconnect", methods=["POST"])
@roles_required("administrator")
def reconnect_partner(partner_id):
    client = _client()
    try:
        known = client.known_cas()
        policy = _require_policy(client)
        partner, _ = _partner_view(client, policy, known, partner_id)
        for conn in partner["connections"]:
            client.disconnect(conn.get("connectionId"))
    except fp.PartnerError as e:
        return _partner_error(e)
    return jsonify({"success": True, "disconnected": len(partner["connections"])})


def _handoff_steps(host, port, own_name, fingerprint=None, direction=None):
    """What the OTHER admin does, per kind of server, in short plain steps.
    ``direction`` is OUR side's choice (we_dial: this hub connects to them;
    they_dial: they connect to us; None: not decided). Only one side may
    connect (G6), so their instructions are always the opposite of ours.
    ``fingerprint`` is accepted for compatibility and no longer shown."""
    where = f"{host}:{port}"

    if direction == "we_dial":
        raven_connect = [gettext("Under \"Who connects\", choose \"They connect to us\". We connect to you.")]
        tak_connect = [gettext("Don't add a connection to us. We connect to you, so keep port 9001 open to us.")]
        hub_connect = [gettext("Don't add a connection to us. We connect to you, so keep port 9102 open to us.")]
    elif direction == "they_dial":
        raven_connect = [
            gettext("Under \"Who connects\", choose \"We connect to them\" and enter %(where)s.", where=where)
        ]
        tak_connect = [
            gettext(
                "Add an Outgoing Connection to %(host)s, port %(port)s, protocol version 2.",
                host=host,
                port=port,
            )
        ]
        hub_connect = [
            gettext("Add an outgoing connection to %(where)s (protocol v2, TLS on).", where=where)
        ]
    else:
        agree = gettext("Agree with us which ONE side connects. Never both.")
        raven_connect = [
            agree,
            gettext("If you connect: choose \"We connect to them\" and enter %(where)s.", where=where),
            gettext("If we connect: choose \"They connect to us\"."),
        ]
        tak_connect = [
            agree,
            gettext(
                "If you connect: add an Outgoing Connection to %(host)s, port %(port)s, protocol version 2.",
                host=host,
                port=port,
            ),
            gettext("If we connect: add nothing, and keep port 9001 open to us."),
        ]
        hub_connect = [
            agree,
            gettext("If you connect: add an outgoing connection to %(where)s (protocol v2, TLS on).", where=where),
            gettext("If we connect: add nothing, and keep port 9102 open to us."),
        ]

    return {
        "raven_hub": [
            gettext("In your Raven, open Federation Hub and click \"Connect a server\"."),
            gettext("Choose \"Raven\"."),
            gettext("Upload our CA file (attached), and send us yours."),
            *raven_connect,
            gettext("Leave \"What to share\" on \"Everything\" and click Connect."),
        ],
        "tak_server": [
            gettext("In TAK Server, go to Configuration > Manage Federates and turn on federation v2."),
            gettext("Upload our CA file (attached) under Manage Federate Certificate Authorities."),
            gettext("Send us your TAK Server's CA file (ca.pem)."),
            *tak_connect,
            gettext(
                "Under Active Connections, open Manage Groups for %(name)s and pick the groups to share. "
                "Nothing is shared until you do.",
                name=own_name,
            ),
        ],
        "other": [
            gettext("Open your Federation Hub admin console."),
            gettext("Add our CA file (attached) as a trusted CA."),
            gettext("Send us your Federation Hub's CA file."),
            *hub_connect,
            gettext("In your hub's policy, link our CA and your TAK Server both ways, sharing all groups."),
            gettext("Save AND activate the policy. Saving alone does nothing."),
        ],
    }


@federation_hub_api.route("/api/fedhub/handoff")
@roles_required("administrator")
def get_handoff():
    client = _client()
    try:
        direction = request.args.get("direction") or None
        if direction is not None:
            direction = fp.validate_direction(direction)
        pem = client.self_ca()
        info = fp.parse_ca_file(pem)
        known = _optional(client.known_cas, [])
        own = fp.own_ca(known) or {}
        port = _v2_port(client)
        partner_id = request.args.get("partner_id")
        kind = request.args.get("kind")
        if partner_id:
            # The partner's actual setup wins over a direction passed alongside
            policy = _require_policy(client)
            partner, _ = _partner_view(client, policy, known, partner_id)
            direction = partner["direction"]
            kind = kind or partner["kind"]
    except fp.PartnerError as e:
        return _partner_error(e)

    host = _broker_host()
    nickname = own.get("nickname") or gettext("this hub")
    fpr = fp.fingerprint(info["sha256"])
    steps = _handoff_steps(host, port, nickname, fpr, direction)
    if kind in fp.KINDS:
        steps = {kind: steps[kind]}
    else:
        # The wizard only offers Raven or a TAK Server with its own Federation
        # Hub; direct TAK Server steps are kept for partners made that way.
        steps.pop("tak_server", None)
    body = {
        "ca_pem": info["pem"].decode(),
        "sha256": info["sha256"],
        "fingerprint": fpr,
        "subject": info["subject"],
        "nickname": own.get("nickname"),
        "not_after": info["not_after"],
        "host": host,
        "port": port,
        "direction": direction,
        "steps": steps,
    }
    fmt = request.args.get("format")
    if fmt not in ("txt", "zip"):
        return jsonify(body)

    titles = {
        "raven_hub": gettext("If you run C4 Raven with its own Federation Hub"),
        "tak_server": gettext("If you run TAK Server"),
        "other": gettext("If you run TAK Server with Federation Hub"),
    }
    lines = [
        gettext("Federating with %(name)s", name=nickname),
        "",
        gettext("Our federation address: %(host)s, port %(port)s (v2)", host=host, port=port),
        "",
    ]
    for key, items in steps.items():
        lines.append(titles[key])
        lines.extend(f"  {i}. {text}" for i, text in enumerate(items, 1))
        lines.append("")
    lines.append(gettext("Our CA file is federation-hub-ca.pem, sent with these instructions."))
    text = "\n".join(lines) + "\n"
    if fmt == "txt":
        return (
            text,
            200,
            {
                "Content-Type": "text/plain; charset=utf-8",
                "Content-Disposition": "attachment; filename=federation-instructions.txt",
            },
        )
    # One file to send: the instructions and our CA, side by side.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("federation-instructions.txt", text)
        z.writestr("federation-hub-ca.pem", body["ca_pem"])
    return (
        buf.getvalue(),
        200,
        {
            "Content-Type": "application/zip",
            "Content-Disposition": "attachment; filename=federation-instructions.zip",
        },
    )


@federation_hub_api.route("/api/fedhub/repair", methods=["POST"])
@roles_required("administrator")
def repair_policy():
    client = _client()
    try:
        with fp.policy_lock():
            known = client.known_cas()
            own = _require_own(known)
            previous, policy = fp.policy_to_change(client)
            new_policy, added = fp.ensure_own_node(policy, own)
            # Also puts back share rules edited outside Raven (the routing_not_applied problem)
            new_policy, rerouted = routing.enforce_current(new_policy, own["uid"])
            if not added and not rerouted:
                return jsonify({"success": True, "changed": False})
            fp.apply_policy(client, new_policy, previous, logger, own_uid=own["uid"])
    except fp.PartnerError as e:
        return _partner_error(e)
    return jsonify({"success": True, "changed": True, "policy": new_policy.get("name")})


@federation_hub_api.route("/api/fedhub/ca_inspect", methods=["GET", "POST"])
@roles_required("administrator")
def inspect_ca():
    client = _client()
    try:
        data = _read_upload("file")
        if data is None:
            raise fp.PartnerError(
                "invalid_ca", gettext("Choose the other server's CA certificate file")
            )
        info = fp.parse_ca_file(data)
        known = client.known_cas()
        existing = fp.find_ca(known, sha256=info["sha256"])
        own = fp.own_ca(known)
        partner_id = None
        if existing is not None and own:
            policy = client.active_policy()
            entry = fp.find_entry(policy, own["uid"], existing["uid"]) if policy else None
            partner_id = entry["id"] if entry else None
    except fp.PartnerError as e:
        return _partner_error(e)
    left = fp.days_left(info["not_after"])
    return jsonify(
        {
            "subject": info["subject"],
            "issuer": info["issuer"],
            "sha256": info["sha256"],
            "fingerprint": fp.fingerprint(info["sha256"]),
            "uid": existing["uid"] if existing else info["uid"],
            "not_after": info["not_after"],
            "days_left": int(left) if left is not None else None,
            "is_ca": info["is_ca"],
            "already_trusted": existing is not None,
            "nickname": existing.get("nickname") if existing else None,
            "is_own": bool(existing and own and existing.get("uid") == own.get("uid")),
            "existing_partner_id": partner_id,
        }
    )


@federation_hub_api.route("/api/fedhub/known_groups/<path:node_id>")
@admin_view("federation_hub")
def get_known_groups(node_id):
    """Groups the hub has seen advertised through a graph node. ``node_id`` is a policy node
    id, or a partner id: then the union over its CA node and its outgoing node."""
    client = _client()
    try:
        node_ids = [node_id]
        policy = client.active_policy()
        if policy and node_id not in fp.entity_ids(policy):
            own = fp.own_ca(client.known_cas())
            entry = fp.find_entry(policy, own["uid"] if own else None, node_id)
            if entry is None:
                raise fp.PartnerError(
                    "not_found", gettext("That partner isn't in the active federation policy"), 404
                )
            node_ids = [n["id"] for n in (entry["ca_node"], entry["outgoing"]) if n]
        groups = []
        for nid in node_ids:
            found = client.json(
                "GET",
                f"/getKnownGroupsForGraphNode/{quote(nid, safe='')}",
                gettext("list known groups"),
            )
            for group in found or []:
                # Route tokens are Raven's own plumbing (Users routing), not groups to pick
                if routing.is_route_token(group if isinstance(group, str) else (group or {}).get("name")):
                    continue
                if group not in groups:
                    groups.append(group)
    except fp.PartnerError as e:
        return _partner_error(e)
    return jsonify(groups)


@federation_hub_api.route("/api/fedhub/federations/<name>/export")
@roles_required("administrator")
def export_federation(name):
    client = _client()
    fmt = request.args.get("format", "json")
    safe_name = quote(name, safe="")
    try:
        if fmt == "yaml":
            content = client.call("GET", f"/graphAsYaml/{safe_name}", gettext("export the policy")).content
            content_type, ext = "text/yaml; charset=utf-8", "yaml"
        elif fmt == "json":
            policy = client.json("GET", f"/federation/{safe_name}", gettext("read the policy"))
            if not policy:
                raise fp.PartnerError("not_found", gettext("No policy with that name"), 404)
            content = client.call("POST", "/policyToJson", gettext("export the policy"), json=policy).content
            content_type, ext = "application/json", "json"
        else:
            raise fp.PartnerError("invalid_format", gettext("Choose JSON or YAML"))
    except fp.PartnerError as e:
        return _partner_error(e)
    filename = "".join(c if c.isalnum() or c in "-_." else "_" for c in name) or "policy"
    return (
        content,
        200,
        {"Content-Type": content_type, "Content-Disposition": f"attachment; filename={filename}.{ext}"},
    )


@federation_hub_api.route("/api/fedhub/tokens", methods=["POST"])
@roles_required("administrator")
def generate_token():
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or not str(body.get("clientGroup") or "").strip():
        return _partner_error(
            fp.PartnerError("invalid_request", gettext("Choose the token group to issue a token for"))
        )
    body = dict(body)
    try:
        body["expiration"] = int(body.get("expiration", -1))
    except (TypeError, ValueError):
        return _partner_error(
            fp.PartnerError("invalid_expiration", gettext("The expiry must be a time in milliseconds, or -1"))
        )
    body.setdefault(
        "clientFingerprint", f"{int(time.time() * 1000)}_{body['clientGroup']}_token_fingerprint"
    )
    return _proxy("POST", "/generateJwtToken", json=body)


@federation_hub_api.route("/api/fedhub/reachability", methods=["POST"])
@roles_required("administrator")
def check_reachability():
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise fp.PartnerError("invalid_request", gettext("Send the host and port as JSON"))
        host = fp.validate_host(data.get("host"))
        port = fp.validate_port(data.get("port") or fp.DEFAULT_V2_PORT)
        result = fp.reachability(host, port, resolver=fp.resolve, connector=fp.tcp_connect)
    except fp.PartnerError as e:
        return _partner_error(e)
    return jsonify(dict(result, host=host, port=port))


@federation_hub_api.route("/api/fedhub/native_url")
@admin_view("federation_hub")
def get_native_url():
    return jsonify({"url": _native_url()})
