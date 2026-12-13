"""The Network admin page: /api/radio/*.

Radio networks (address ranges IP radios hand out) are edited here and stored in radio_networks;
the topology lists every local device heard in the last 24 h, grouped by the network it connects
from; admins can TAK-ping or ICMP-ping a device, ping a whole network, and disconnect a device.

Access: full administrators for everything; read-only admins (admin_viewer with the
"radio_network" area) for the GETs only, and they never get an address or a range (``ip``,
``cidr`` and ``target_ip`` are null) and every ``can.*`` is false. In TAK Server mode every route
answers 404 {"error": "not_available"}.

Probes (raven/radio_probe.py) only ever target what the database says: the ICMP target is the
device's stored euds.last_ip and the TAK ping goes to the live connection holding the device.
Nothing in a request names an address or a routing key.
"""

import importlib
import ipaddress
import re
from datetime import UTC, datetime, timedelta

from flask import Blueprint, jsonify, request
from flask import current_app as app
from flask_security import current_user
from sqlalchemy import exc as sa_exc
from sqlalchemy import func, or_, select

from raven import radio_probe
from raven.admin_view import admin_view, is_full_admin, viewer_areas
from raven.audit import client_ip, current_username, record_audit_event
from raven.extensions import db, logger
from raven.models.EUD import EUD
from raven.models.EUDConnectEvent import EUDConnectEvent
from raven.models.RadioNetwork import RADIO_TYPES, RadioNetwork

radio_api_blueprint = Blueprint("radio_api_blueprint", __name__)

AREA = "radio_network"
STALE_S = 60
LOST_S = 600
WINDOW_S = 24 * 3600
MAX_DEVICES = 1000
NAME_MAX = 64
MIN_PREFIX = {4: 8, 6: 32}
LARGE_PREFIX = {4: 12, 6: 48}
CONNECTED = "Connected"
KINDS = ("radio", "gateway", "relayed", "phone")
CLUSTER_UNMATCHED = "unmatched"
CLUSTER_INTERNET = "internet"

# A uid in a URL: printable, no whitespace, slashes or control characters
_UID_RE = re.compile(r"^[^\s/\\\x00-\x1f\x7f]{1,255}$")
_JOB_RE = re.compile(r"^[0-9a-f]{32}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_SHARED_ADDRESS_SPACE = ipaddress.ip_network("100.64.0.0/10")


# ------------------------------------------------------------------------------- basics


def _error(code, message, status, **extra):
    return jsonify({"error": code, "message": message, **extra}), status


@radio_api_blueprint.before_request
def _not_in_tak_mode():
    from raven.tak import tak_mode

    if tak_mode():
        return _error("not_available", "The Network page isn't available in TAK Server mode.", 404)
    return None


def _now():
    return datetime.now(UTC)


def _utc(dt):
    """dt as an aware UTC datetime (naive values are UTC: SQLite and the naive columns)."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _iso(dt):
    return radio_probe.utc_iso(_utc(dt)) if dt is not None else None


def _hide():
    """True for a read-only admin: no addresses, no ranges, no actions."""
    return not is_full_admin(current_user)


def _json_body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def _valid_uid(uid):
    return isinstance(uid, str) and bool(_UID_RE.match(uid)) and len(uid.encode("utf-8")) <= 255


def _local_device(uid):
    """The local (not federated) euds row of ``uid``, or None."""
    if not _valid_uid(uid):
        return None
    eud = db.session.execute(select(EUD).where(EUD.uid == uid)).scalar_one_or_none()
    if eud is None or eud.federated_from:
        return None
    return eud


# ------------------------------------------------------------------------ classification


def _networks():
    return list(db.session.execute(select(RadioNetwork).order_by(RadioNetwork.id)).scalars())


def _platform_radio(eud):
    from raven import radio_link

    return (eud.platform or "") in radio_link._RADIO_PLATFORMS


def _last_heard(eud):
    times = [_utc(t) for t in (eud.last_rx_at, eud.last_event_time) if t is not None]
    return max(times) if times else None


def _is_live(eud):
    return eud is not None and eud.last_status == CONNECTED


class _Index:
    """Lookups over a set of euds rows: gateways by uid or callsign, relays per gateway."""

    def __init__(self, euds):
        self.by_uid = {e.uid: e for e in euds}
        self.by_callsign = {e.callsign: e for e in euds if e.callsign}
        self.relays = {}
        for eud in euds:
            gateway = self.gateway(eud)
            if gateway is not None:
                self.relays.setdefault(gateway.uid, []).append(eud.uid)

    def gateway(self, eud):
        """The gateway row of a relayed device (relayed_by is a callsign, else a uid)."""
        if not eud.relayed_by:
            return None
        gateway = self.by_uid.get(eud.relayed_by) or self.by_callsign.get(eud.relayed_by)
        if gateway is None or gateway.uid == eud.uid:
            return None
        return gateway


def _load_index(euds):
    """An _Index over ``euds`` plus every gateway they name (even one not heard lately)."""
    names = {e.relayed_by for e in euds if e.relayed_by}
    known = {e.uid for e in euds} | {e.callsign for e in euds if e.callsign}
    missing = names - known
    extra = []
    if missing:
        extra = list(
            db.session.execute(
                select(EUD).where(
                    EUD.federated_from.is_(None), or_(EUD.uid.in_(missing), EUD.callsign.in_(missing))
                )
            ).scalars()
        )
    return _Index(list(euds) + extra)


def _own_network(eud, networks):
    """The radio network a directly connected device connects from: matched live from its
    stored address, else the stored match."""
    from raven import radio_link

    if eud.last_ip:
        return radio_link.match_network(eud.last_ip, networks)
    if eud.radio_network_id is not None:
        for network in networks:
            if network.id == eud.radio_network_id:
                return network
    return None


def _own_cluster(eud, networks):
    network = _own_network(eud, networks)
    if network is not None:
        return str(network.id), network.id
    if eud.connection_transport in ("tcp", "udp"):
        return CLUSTER_UNMATCHED, None
    return CLUSTER_INTERNET, None


def _classify(eud, index, networks):
    """{"kind", "cluster", "network_id", "gateway"} for one device."""
    gateway = index.gateway(eud)
    if gateway is not None:
        cluster, network_id = _own_cluster(gateway, networks)
    elif eud.relayed_by:
        cluster, network_id = CLUSTER_UNMATCHED, None  # its gateway is unknown, but it's a radio
    else:
        cluster, network_id = _own_cluster(eud, networks)
    if _platform_radio(eud):
        kind = "relayed" if eud.relayed_by else "radio"
    elif index.relays.get(eud.uid):
        kind = "gateway"
    elif eud.relayed_by:
        kind = "relayed"
    elif eud.connection_transport in ("tcp", "udp"):
        kind = "radio"
    else:
        kind = "phone"  # TLS, or not known yet (a device that hasn't reconnected since upgrade)
    return {"kind": kind, "cluster": cluster, "network_id": network_id, "gateway": gateway}


def _connection_of(eud, index):
    """The device whose connection carries ``eud``: itself, or its gateway when relayed (None
    when relayed through an unknown gateway)."""
    if eud.relayed_by:
        return index.gateway(eud)
    return eud


def _capabilities(eud, index, cluster=None):
    """What a full admin can do to the device right now. Ping is for radios only: a device
    on the internet or cellular (``cluster`` CLUSTER_INTERNET) is talking to the server if
    it's live, and its address is usually a router that won't answer anyway."""
    carrier = _connection_of(eud, index)
    live = _is_live(carrier)
    pingable = cluster != CLUSTER_INTERNET
    tak = bool(pingable and live and carrier.connection_transport != "udp" and not _platform_radio(eud))
    icmp = bool(pingable and radio_probe.icmp_target(eud.last_ip) is not None and radio_probe.icmp_available())
    return {"tak_ping": tak, "icmp_ping": icmp, "disconnect": bool(live)}


def _recent_devices(now):
    """Local devices heard in the last 24 h, newest first: (rows, truncated)."""
    cutoff = (now - timedelta(seconds=WINDOW_S)).replace(tzinfo=None)
    rows = db.session.execute(
        select(EUD).where(
            EUD.federated_from.is_(None),
            or_(EUD.last_rx_at >= cutoff, EUD.last_event_time >= cutoff),
        )
    ).scalars()
    floor = datetime.min.replace(tzinfo=UTC)
    rows = sorted(rows, key=lambda e: (_last_heard(e) or floor, e.uid), reverse=True)
    return rows[:MAX_DEVICES], len(rows) > MAX_DEVICES


MAX_FEDERATED = 500


def _federated_devices(now):
    """Devices learnt from federation partners heard in the last 24 h, newest first, for
    the map's optional Federation layer: who is on each partner server."""
    from raven import fedhub_names

    cutoff = (now - timedelta(seconds=WINDOW_S)).replace(tzinfo=None)
    rows = db.session.execute(
        select(EUD).where(
            EUD.federated_from.is_not(None),
            or_(EUD.last_rx_at >= cutoff, EUD.last_event_time >= cutoff),
        )
    ).scalars()
    floor = datetime.min.replace(tzinfo=UTC)
    rows = sorted(rows, key=lambda e: (_last_heard(e) or floor, e.uid), reverse=True)[:MAX_FEDERATED]
    out = []
    for eud in rows:
        heard = _last_heard(eud)
        out.append(
            {
                "uid": eud.uid,
                "callsign": eud.callsign,
                "user": eud.user.username if eud.user is not None else None,
                "from": eud.federated_from_name(),
                "from_id": fedhub_names.server_base(eud.federated_from),
                "last_heard": _iso(heard),
                "health": _health(heard, now),
            }
        )
    return out


def _health(last_heard, now):
    if last_heard is None:
        return "lost"
    age = (now - last_heard).total_seconds()
    if age < STALE_S:
        return "live"
    if age <= LOST_S:
        return "stale"
    return "lost"


# --------------------------------------------------------------------------- networks


def _network_json(network, counts, hide):
    cidr = None if hide else network.cidr
    single = ipaddress.ip_network(network.cidr).num_addresses == 1
    return {
        "id": network.id,
        "name": network.name,
        "cidr": cidr,
        "single_address": single,
        "radio_type": network.radio_type,
        "devices": counts.get(network.id, {"total": 0, "live": 0, "stale": 0, "lost": 0}),
    }


def _device_counts(networks, now):
    rows, _ = _recent_devices(now)
    index = _load_index(rows)
    counts = {}
    for eud in rows:
        info = _classify(eud, index, networks)
        if info["network_id"] is None:
            continue
        entry = counts.setdefault(info["network_id"], {"total": 0, "live": 0, "stale": 0, "lost": 0})
        entry["total"] += 1
        entry[_health(_last_heard(eud), now)] += 1
    return counts


@radio_api_blueprint.route("/api/radio/networks", methods=["GET"])
@admin_view(AREA)
def list_networks():
    networks = _networks()
    counts = _device_counts(networks, _now())
    hide = _hide()
    return jsonify(
        {"networks": [_network_json(n, counts, hide) for n in networks], "can_edit": not hide}
    )


class _Invalid(Exception):
    def __init__(self, code, message, status=400, **extra):
        super().__init__(message)
        self.code, self.message, self.status, self.extra = code, message, status, extra

    def response(self):
        return _error(self.code, self.message, self.status, **self.extra)

    def to_json(self):
        return {"error": self.code, "message": self.message, **self.extra}


def _is_private(network):
    if network.version == 4 and network.subnet_of(_SHARED_ADDRESS_SPACE):
        return True
    return network.is_private


def parse_cidr(value):
    """The normalised ip_network of a range or single address typed by an admin. Raises
    _Invalid (invalid_cidr, with a "suggestion" when host bits are set; range_too_large)."""
    example = "Enter an address range like 10.20.0.0/16, or one address like 10.20.1.5."
    if not isinstance(value, str):
        raise _Invalid("invalid_cidr", example)
    text = value.strip()
    if not text or len(text) > 64 or "%" in text or _CONTROL_RE.search(text):
        raise _Invalid("invalid_cidr", example)
    try:
        if "/" in text:
            prefix = text.split("/", 1)[1]
            if not prefix.isdigit():
                raise ValueError(prefix)
            loose = ipaddress.ip_network(text, strict=False)
            _check_size(loose)  # too wide is the bigger problem than host bits
            try:
                network = ipaddress.ip_network(text, strict=True)
            except ValueError:
                raise _Invalid(
                    "invalid_cidr",
                    f"{text} has host bits set. Use {loose}.",
                    suggestion=str(loose),
                ) from None
        else:
            network = ipaddress.ip_network(ipaddress.ip_address(text))
    except _Invalid:
        raise
    except ValueError:
        raise _Invalid("invalid_cidr", example) from None
    if isinstance(network, ipaddress.IPv6Network) and network.network_address.ipv4_mapped:
        raise _Invalid("invalid_cidr", "Enter IPv4 ranges in IPv4 form, like 10.20.0.0/16.")
    _check_size(network)
    return network


def _check_size(network):
    if network.prefixlen < MIN_PREFIX[network.version]:
        raise _Invalid(
            "range_too_large",
            "That covers over 16 million addresses, including people on the internet. "
            f"Use a range of /{MIN_PREFIX[network.version]} or narrower.",
        )


def _range_warnings(network, others):
    """(warnings, overlaps) for ``network`` against the other networks."""
    warnings, overlaps = [], []
    for other in others:
        try:
            parsed = ipaddress.ip_network(other.cidr)
        except ValueError:
            continue
        if parsed.version != network.version or not network.overlaps(parsed):
            continue
        winner = "this" if network.prefixlen > parsed.prefixlen else "other"
        overlaps.append({"id": other.id, "name": other.name, "cidr": other.cidr, "winner": winner})
        narrower = "this one" if winner == "this" else other.name
        warnings.append(
            {
                "code": "overlap",
                "message": f"Overlaps {other.name} ({other.cidr}). Devices in both go to the narrower "
                f"range ({narrower}).",
                "other": {"id": other.id, "name": other.name, "cidr": other.cidr},
            }
        )
    if network.prefixlen < LARGE_PREFIX[network.version]:
        warnings.append(
            {
                "code": "very_large",
                "message": "Very large range: check it only covers your radios' addresses.",
            }
        )
    if not _is_private(network):
        warnings.append(
            {
                "code": "public_range",
                "message": "This isn't a private range: phones on the internet from these addresses "
                "will be counted as radio users.",
            }
        )
    return warnings, overlaps


def _validate(data, existing_id=None):
    """(name, network, radio_type) from a POST/PUT body, or raises _Invalid."""
    if data is None:
        raise _Invalid("invalid_request", "Send the network as JSON: {\"name\", \"cidr\", \"radio_type\"}.")
    name = data.get("name")
    if not isinstance(name, str) or not name.strip():
        raise _Invalid("invalid_name", "Give the network a name.")
    name = name.strip()
    if len(name) > NAME_MAX or _CONTROL_RE.search(name):
        raise _Invalid("invalid_name", f"Use a name of up to {NAME_MAX} characters, on one line.")
    radio_type = data.get("radio_type")
    if radio_type == "":
        radio_type = None
    if radio_type is not None and radio_type not in RADIO_TYPES:
        raise _Invalid("invalid_request", "Radio type must be one of " + ", ".join(RADIO_TYPES) + ", or empty.")
    network = parse_cidr(data.get("cidr"))
    query = select(RadioNetwork).where(func.lower(RadioNetwork.name) == name.lower())
    if existing_id is not None:
        query = query.where(RadioNetwork.id != existing_id)
    clash = db.session.execute(query).scalars().first()
    if clash is not None:
        raise _Invalid("duplicate_name", f"Another network is already called {clash.name}.", 409)
    query = select(RadioNetwork).where(RadioNetwork.cidr == str(network))
    if existing_id is not None:
        query = query.where(RadioNetwork.id != existing_id)
    clash = db.session.execute(query).scalars().first()
    if clash is not None:
        raise _Invalid("duplicate_range", f"{network} is already listed as {clash.name}.", 409)
    return name, network, radio_type


def _connected():
    """Connected local devices."""
    rows = list(
        db.session.execute(
            select(EUD).where(
                EUD.federated_from.is_(None),
                EUD.last_status == CONNECTED,
            )
        ).scalars()
    )
    return rows


def _members(network_id, networks, now):
    """(direct, relayed): connected devices whose own address puts them in ``network_id``, and
    the online relayed devices behind them."""
    from raven import radio_link

    rows = _connected()
    direct = [
        e for e in rows
        if not e.relayed_by and e.last_ip
        and getattr(radio_link.match_network(e.last_ip, networks), "id", None) == network_id
    ]
    gateway_names = {e.uid for e in direct} | {e.callsign for e in direct if e.callsign}
    relayed = 0
    if gateway_names:
        cutoff = (now - timedelta(seconds=LOST_S)).replace(tzinfo=None)
        relayed = len(
            db.session.execute(
                select(EUD.id).where(
                    EUD.federated_from.is_(None),
                    EUD.relayed_by.in_(gateway_names),
                    or_(EUD.last_rx_at >= cutoff, EUD.last_event_time >= cutoff),
                )
            ).all()
        )
    return len(direct), relayed


class _Draft:
    """A network as it would be after a save (for match_network)."""

    def __init__(self, network_id, cidr):
        self.id, self.cidr = network_id, cidr


def reclassify():
    """Re-matches every local device that connected on its own (not relayed) against the
    networks now stored, writing euds.radio_network(_id) where they changed. Returns how many
    rows changed."""
    from raven import radio_link

    networks = _networks()
    changed = 0
    rows = db.session.execute(
        select(EUD).where(
            EUD.federated_from.is_(None),
            EUD.relayed_by.is_(None),
            or_(EUD.last_ip.isnot(None), EUD.radio_network_id.isnot(None), EUD.radio_network.isnot(None)),
        )
    ).scalars()
    for eud in rows:
        columns = radio_link.network_columns(radio_link.match_network(eud.last_ip, networks))
        if eud.radio_network != columns["radio_network"] or eud.radio_network_id != columns["radio_network_id"]:
            eud.radio_network = columns["radio_network"]
            eud.radio_network_id = columns["radio_network_id"]
            changed += 1
    return changed


def _after_change():
    radio_probe.announce_networks_changed(app._get_current_object())


def _save(network, data):
    try:
        name, parsed, radio_type = _validate(data, existing_id=network.id)
    except _Invalid as e:
        return e.response()
    others = [n for n in _networks() if n.id != network.id]
    network.name, network.cidr, network.radio_type = name, str(parsed), radio_type
    is_new = network.id is None
    if is_new:
        db.session.add(network)
    try:
        db.session.flush()
        reclassify()
        db.session.commit()
    except sa_exc.IntegrityError as e:  # a concurrent save of the same name or range
        db.session.rollback()
        logger.error(f"Network page: couldn't save {name}: {e}")
        return _error("duplicate_name", "Another network with this name or range was just saved.", 409)
    except Exception as e:  # noqa: BLE001
        db.session.rollback()
        logger.error(f"Network page: couldn't save {name}: {e}")
        return _error("internal_error", "The network couldn't be saved. Nothing was changed.", 500)
    _after_change()
    warnings, _ = _range_warnings(parsed, others)
    devices, relayed = _members(network.id, _networks(), _now())
    counts = _device_counts(_networks(), _now())
    body = {
        "network": _network_json(network, counts, False),
        "warnings": warnings,
        "moved": {"devices": devices, "relayed": relayed},
    }
    return jsonify(body), 201 if is_new else 200


@radio_api_blueprint.route("/api/radio/networks", methods=["POST"])
@admin_view()
def create_network():
    return _save(RadioNetwork(), _json_body())


def _network_or_404(network_id):
    network = db.session.get(RadioNetwork, network_id)
    if network is None:
        return None, _error("not_found", "That radio network doesn't exist (any more).", 404)
    return network, None


@radio_api_blueprint.route("/api/radio/networks/<int:network_id>", methods=["PUT"])
@admin_view()
def update_network(network_id):
    network, error = _network_or_404(network_id)
    if error:
        return error
    return _save(network, _json_body())


@radio_api_blueprint.route("/api/radio/networks/<int:network_id>", methods=["DELETE"])
@admin_view()
def delete_network(network_id):
    network, error = _network_or_404(network_id)
    if error:
        return error
    networks = _networks()
    devices, relayed = _members(network.id, networks, _now())
    # Not left to ON DELETE SET NULL: every device is re-matched against the remaining ranges
    db.session.delete(network)
    try:
        db.session.flush()
        reclassify()
        db.session.commit()
    except Exception as e:  # noqa: BLE001
        db.session.rollback()
        logger.error(f"Network page: couldn't delete network {network_id}: {e}")
        return _error("internal_error", "The network couldn't be removed. Nothing was changed.", 500)
    _after_change()
    return jsonify({"moved": {"devices": devices, "relayed": relayed}})


@radio_api_blueprint.route("/api/radio/networks/preview", methods=["POST"])
@admin_view()
def preview_network():
    data = _json_body()
    if data is None:
        return _error("invalid_request", "Send {\"cidr\": ..., \"id\": optional network id}.", 400)
    network_id = data.get("id")
    if network_id is not None:
        if isinstance(network_id, bool) or not isinstance(network_id, int):
            return _error("invalid_request", "\"id\" must be a network id.", 400)
        _, error = _network_or_404(network_id)
        if error:
            return error
    body = {"cidr": None, "moves_in": 0, "moves_in_relayed": 0, "overlaps": [], "warnings": [], "error": None}
    try:
        parsed = parse_cidr(data.get("cidr"))
    except _Invalid as e:
        body["error"] = e.to_json()
        return jsonify(body)
    body["cidr"] = str(parsed)
    others = [n for n in _networks() if n.id != network_id]
    clash = next((n for n in others if n.cidr == str(parsed)), None)
    if clash is not None:
        body["error"] = _Invalid("duplicate_range", f"{parsed} is already listed as {clash.name}.", 409).to_json()
    warnings, overlaps = _range_warnings(parsed, others)
    body["warnings"], body["overlaps"] = warnings, overlaps
    # Who'd be in it after a save: the other networks plus this one (a new one sorts last)
    draft_id = network_id if network_id is not None else float("inf")
    draft = _Draft(draft_id, str(parsed))
    body["moves_in"], body["moves_in_relayed"] = _members(draft_id, others + [draft], _now())
    return jsonify(body)


# --------------------------------------------------------------------------- topology


def _latest_points(uids):
    """{uid: Point} of each device's newest position."""
    from raven.models.Point import Point

    if not uids:
        return {}
    newest = (
        select(Point.device_uid, func.max(Point.id).label("id"))
        .where(Point.device_uid.in_(uids))
        .group_by(Point.device_uid)
        .subquery()
    )
    rows = db.session.execute(select(Point).join(newest, Point.id == newest.c.id)).scalars()
    return {p.device_uid: p for p in rows}


def _reconnects(uids, now):
    if not uids:
        return {}
    since = now - timedelta(seconds=3600)
    rows = db.session.execute(
        select(EUDConnectEvent.eud_uid, func.count(EUDConnectEvent.id))
        .where(EUDConnectEvent.eud_uid.in_(uids), EUDConnectEvent.at >= since)
        .group_by(EUDConnectEvent.eud_uid)
    )
    return {uid: max(count - 1, 0) for uid, count in rows}


_partner_cache = {}
_PARTNER_TTL_S = 60


def _partner_names():
    """{partner_id: name} from Federation Hub, cached for a minute; {} when the hub isn't set up
    or doesn't answer (names then fall back to the partner id)."""
    import time

    cached = _partner_cache.get("names")
    if cached and time.monotonic() - cached[0] < _PARTNER_TTL_S:
        return cached[1]
    names = {}
    try:
        from raven.fedhub_settings import hub_api_configured

        if hub_api_configured(app.config):
            # Import the module itself: the package re-exports a Blueprint
            # under the same name, which has none of these helpers.
            fh = importlib.import_module("raven.blueprints.raven_api.federation_hub_api")

            client = fh._client()
            known = client.known_cas()
            partners = fh._policy_partners(client, client.active_policy(), known)
            names = {p["id"]: p.get("name") or p["id"] for p in partners or []}
    except Exception as e:  # noqa: BLE001
        logger.debug(f"Network page: partner names unavailable: {e}")
    _partner_cache["names"] = (time.monotonic(), names)
    return names


def _partners_by_device(rows):
    """{uid: [{"id", "name"}]} from Users routing: the partners the device's user is routed to."""
    from raven import fedhub_routing

    try:
        user_routes = fedhub_routing.routes_by_user()
    except Exception as e:  # noqa: BLE001
        logger.debug(f"Network page: routes unavailable: {e}")
        return {}
    if not user_routes:
        return {}
    names = _partner_names()
    out = {}
    for eud in rows:
        ids = list(user_routes.get(eud.user_id, [])) if eud.user_id is not None else []
        if ids:
            out[eud.uid] = [{"id": p, "name": names.get(p, p)} for p in ids]
    return out


def _position(point):
    if point is None or point.latitude is None or point.longitude is None:
        return None
    return {"lat": point.latitude, "lon": point.longitude, "hae": point.hae, "at": _iso(point.timestamp)}


@radio_api_blueprint.route("/api/radio/topology", methods=["GET"])
@admin_view(AREA)
def topology():
    now = _now()
    hide = _hide()
    networks = _networks()
    rows, truncated = _recent_devices(now)
    index = _load_index(rows)
    uids = [e.uid for e in rows]
    points = _latest_points(uids)
    reconnects = _reconnects(uids, now)
    show_partners = not hide or "federation_hub" in viewer_areas(current_user)
    partners = _partners_by_device(rows) if show_partners else {}
    icmp = radio_probe.icmp_available()
    listed = set(uids)

    summary = {"online_by_kind": dict.fromkeys(KINDS, 0), "stale": 0, "lost": 0, "networks": len(networks)}
    devices = []
    for eud in rows:
        info = _classify(eud, index, networks)
        heard = _last_heard(eud)
        health = _health(heard, now)
        if health != "lost":
            summary["online_by_kind"][info["kind"]] += 1
        if health in ("stale", "lost"):
            summary[health] += 1
        point = points.get(eud.uid)
        gateway = info["gateway"]
        can = _capabilities(eud, index, info["cluster"]) if not hide else {"tak_ping": False, "icmp_ping": False, "disconnect": False}
        devices.append(
            {
                "uid": eud.uid,
                "callsign": eud.callsign,
                "kind": info["kind"],
                "platform": eud.platform,
                "user": eud.user.username if eud.user is not None else None,
                "transport": eud.connection_transport,
                "cluster": info["cluster"],
                "network_id": info["network_id"],
                "relayed_by": gateway.uid if gateway is not None else (eud.relayed_by or None),
                "relays": [u for u in index.relays.get(eud.uid, []) if u in listed],
                "ip": None if hide else eud.last_ip,
                "last_heard": _iso(heard),
                "connected_since": _iso(eud.connected_since) if _is_live(eud) else None,
                "reconnects_1h": reconnects.get(eud.uid, 0),
                "msg_rate_per_min": eud.msg_rate_per_min,
                "battery": int(point.battery) if point is not None and point.battery is not None else None,
                "position": _position(point),
                "partners": partners.get(eud.uid, []),
                "can": can,
            }
        )
    return jsonify(
        {
            "generated_at": _iso(now),
            "thresholds": {"stale_s": STALE_S, "lost_s": LOST_S},
            "server": {
                "tls_port": app.config.get("RAVEN_SSL_STREAMING_PORT", 8089),
                "tcp_port": app.config.get("RAVEN_TCP_STREAMING_PORT", 8088),
            },
            "icmp_available": icmp,
            "summary": summary,
            "devices": devices,
            "truncated": truncated,
            # Who is on each partner server (federation layer); [] for viewers without Federation Hub
            "federated": _federated_devices(now) if show_partners else [],
        }
    )


# --------------------------------------------------------------------------------- probes


def _audit(action, eud, actor, ok, summary, details, ip=None):
    record_audit_event(
        "radio",
        action,
        actor=actor,
        success=ok,
        summary=summary[:255],
        details=details,
        ip=ip,
    )


def _ping_fields(method, outcome, rtt_ms, sent, lost, measured_via=None, target_ip=None):
    return {
        "method": method,
        "outcome": outcome,
        "ok": outcome in ("pong", "reply"),
        "rtt_ms": rtt_ms,
        "sent": sent,
        "lost": lost,
        "at": _iso(_now()),
        "measured_via": measured_via,
        "target_ip": target_ip,
    }


def _tak_ping_device(eud_uid, carrier_uid, measured_via, flask_app):
    """TAK ping fields (raises Offline / BrokerUnavailable)."""
    reply = radio_probe.tak_ping(flask_app, carrier_uid, eud_uid)
    outcome = reply["outcome"]
    return _ping_fields(
        "tak", outcome, reply.get("rtt_ms"), 1, 0 if outcome == "pong" else 1, measured_via=measured_via
    )


def _icmp_ping_device(last_ip):
    address = radio_probe.icmp_target(last_ip)
    result = radio_probe.icmp_ping(address)
    return _ping_fields("icmp", result["outcome"], result["rtt_ms"], result["sent"], result["lost"],
                        target_ip=str(address))


@radio_api_blueprint.route("/api/radio/devices/<string:uid>/ping", methods=["POST"])
@admin_view()
def ping_device(uid):
    if not _valid_uid(uid):
        return _error("invalid_request", "That isn't a device uid.", 400)
    data = _json_body()
    method = data.get("method") if data else None
    if method not in ("tak", "icmp"):
        return _error("invalid_request", "Send {\"method\": \"tak\"} or {\"method\": \"icmp\"}.", 400)
    eud = _local_device(uid)
    if eud is None:
        return _error("not_found", "No local device has that uid.", 404)
    index = _load_index([eud])
    label = eud.callsign or eud.uid
    actor = current_username()
    flask_app = app._get_current_object()
    if _classify(eud, index, _networks())["cluster"] == CLUSTER_INTERNET:
        return _error("not_a_radio", f"{label} is on the internet or cellular, not a radio: ping is for radios.", 409)

    if method == "icmp":
        # The only target is the address stored for this device; nothing from the request
        if radio_probe.icmp_target(eud.last_ip) is None:
            return _error("no_ip", f"Raven has no address for {label} to ping.", 409)
        if not radio_probe.icmp_available():
            return _error(
                "icmp_unavailable",
                "This server can't send pings (ICMP isn't allowed for the Raven service).",
                503,
            )
        wait = radio_probe.limiter.reserve(eud.uid)
        if wait is not None:
            return _error("rate_limited", f"Wait {wait} s before pinging again.", 429, retry_after_s=wait)
        try:
            result = _icmp_ping_device(eud.last_ip)
        except radio_probe.IcmpUnavailable:
            _audit("radio_ping", eud, actor, False, f"ICMP ping {label}",
                   f"uid={eud.uid} method=icmp error=icmp_unavailable")
            return _error("icmp_unavailable", "This server can't send pings right now.", 503)
        _audit(
            "radio_ping", eud, actor, result["ok"], f"ICMP ping {label}",
            f"uid={eud.uid} method=icmp target={result['target_ip']} outcome={result['outcome']} "
            f"rtt_ms={result['rtt_ms']}",
        )
        return jsonify(result)

    if _platform_radio(eud):
        return _error("invalid_request", f"{label} is bridged in by a gateway and can't answer a TAK ping.", 400)
    carrier = _connection_of(eud, index)
    if not _is_live(carrier):
        return _error("offline", f"{label} has no live connection to this server.", 409)
    if carrier.connection_transport == "udp":
        return _error("invalid_request", f"{label} sends over UDP, which can't carry a TAK ping.", 400)
    wait = radio_probe.limiter.reserve(eud.uid)
    if wait is not None:
        return _error("rate_limited", f"Wait {wait} s before pinging again.", 429, retry_after_s=wait)
    measured_via = (carrier.callsign or carrier.uid) if carrier is not eud else None
    try:
        result = _tak_ping_device(eud.uid, carrier.uid, measured_via, flask_app)
    except radio_probe.Offline:
        _audit("radio_ping", eud, actor, False, f"TAK ping {label}", f"uid={eud.uid} method=tak error=offline")
        return _error("offline", f"{label} has no live connection to this server.", 409)
    except radio_probe.BrokerUnavailable as e:
        logger.error(f"Network page: TAK ping of {eud.uid} failed: {e}")
        _audit("radio_ping", eud, actor, False, f"TAK ping {label}", f"uid={eud.uid} method=tak error=broker")
        return _error("service_unavailable", "Raven's message broker isn't answering. Try again shortly.", 503)
    _audit(
        "radio_ping", eud, actor, result["ok"], f"TAK ping {label}",
        f"uid={eud.uid} method=tak via={carrier.uid} outcome={result['outcome']} rtt_ms={result['rtt_ms']}",
    )
    return jsonify(result)


@radio_api_blueprint.route("/api/radio/networks/<int:network_id>/ping_all", methods=["POST"])
@admin_view()
def ping_all_devices(network_id):
    data = _json_body()
    if not data or data.get("method", "tak") != "tak":
        return _error("invalid_request", "Send {\"method\": \"tak\"}.", 400)
    network, error = _network_or_404(network_id)
    if error:
        return error
    networks = _networks()
    rows, _ = _recent_devices(_now())
    index = _load_index(rows)
    targets, skipped = [], 0
    for eud in rows:
        info = _classify(eud, index, networks)
        if info["network_id"] != network.id:
            continue
        if not _capabilities(eud, index)["tak_ping"]:
            skipped += 1
            continue
        carrier = _connection_of(eud, index)
        targets.append(
            {
                "uid": eud.uid,
                "callsign": eud.callsign,
                "carrier": carrier.uid,
                "measured_via": (carrier.callsign or carrier.uid) if carrier is not eud else None,
            }
        )
    flask_app = app._get_current_object()
    actor = current_username()
    ip = client_ip()

    def probe(device, job):
        label = device.get("callsign") or device["uid"]
        try:
            result = _tak_ping_device(device["uid"], device["carrier"], device["measured_via"], flask_app)
            failure = None
        except radio_probe.Offline:
            result, failure = None, "offline"
        except radio_probe.BrokerUnavailable:
            result, failure = None, "broker"
        if result is None:
            result = _ping_fields("tak", "none", None, 1, 1, measured_via=device["measured_via"])
            result["error"] = failure
        with flask_app.app_context():
            try:
                _audit(
                    "radio_ping", None, actor, result["ok"], f"TAK ping {label} (ping all)",
                    f"uid={device['uid']} method=tak via={device['carrier']} job={job.id} "
                    f"outcome={result['outcome']} rtt_ms={result['rtt_ms']}" + (f" error={failure}" if failure else ""),
                    ip=ip,
                )
            finally:
                db.session.remove()
        return result

    try:
        job = radio_probe.start_job(network.id, targets, skipped, actor, probe)
    except radio_probe.Busy as e:
        return _error("busy", f"{network.name} is already being pinged.", 409, job_id=e.job.id)
    return jsonify({"job_id": job.id}), 202


def _job_or_404(job_id):
    if not isinstance(job_id, str) or not _JOB_RE.match(job_id):
        return None, _error("invalid_request", "That isn't a job id.", 400)
    job = radio_probe.get_job(job_id)
    if job is None:
        return None, _error("not_found", "That ping job doesn't exist (finished jobs are kept 10 minutes).", 404)
    return job, None


@radio_api_blueprint.route("/api/radio/jobs/<string:job_id>", methods=["GET"])
@admin_view(AREA)
def get_ping_job(job_id):
    job, error = _job_or_404(job_id)
    if error:
        return error
    return jsonify(job.to_json(hide_ips=_hide()))


@radio_api_blueprint.route("/api/radio/jobs/<string:job_id>", methods=["DELETE"])
@admin_view()
def cancel_ping_job(job_id):
    job, error = _job_or_404(job_id)
    if error:
        return error
    radio_probe.cancel_job(job.id)
    return jsonify(job.to_json())


@radio_api_blueprint.route("/api/radio/devices/<string:uid>/disconnect", methods=["POST"])
@admin_view()
def disconnect_device(uid):
    if not _valid_uid(uid):
        return _error("invalid_request", "That isn't a device uid.", 400)
    eud = _local_device(uid)
    if eud is None:
        return _error("not_found", "No local device has that uid.", 404)
    index = _load_index([eud])
    carrier = _connection_of(eud, index)
    label = eud.callsign or eud.uid
    actor = current_username()
    if not _is_live(carrier):
        return _error("offline", f"{label} has no live connection to this server.", 409)
    # Everything the carrier relays drops off with it
    relayed_names = [carrier.uid] + ([carrier.callsign] if carrier.callsign else [])
    relayed = sorted(
        db.session.execute(
            select(EUD.uid).where(
                EUD.federated_from.is_(None), EUD.relayed_by.in_(relayed_names), EUD.uid != carrier.uid
            )
        ).scalars()
    )
    try:
        radio_probe.publish_control(
            app._get_current_object(), carrier.uid, {"action": "disconnect", "uid": carrier.uid}
        )
    except radio_probe.Offline:
        _audit("radio_disconnect", eud, actor, False, f"Disconnect {label}",
               f"uid={eud.uid} via={carrier.uid} error=offline")
        return _error("offline", f"{label} has no live connection to this server.", 409)
    except radio_probe.BrokerUnavailable as e:
        logger.error(f"Network page: disconnect of {carrier.uid} failed: {e}")
        _audit("radio_disconnect", eud, actor, False, f"Disconnect {label}",
               f"uid={eud.uid} via={carrier.uid} error=broker")
        return _error("service_unavailable", "Raven's message broker isn't answering. Try again shortly.", 503)
    dropped = [carrier.uid] + relayed
    _audit(
        "radio_disconnect", eud, actor, True,
        f"Disconnected {carrier.callsign or carrier.uid}" + (f" ({len(relayed)} relayed)" if relayed else ""),
        f"uid={eud.uid} connection={carrier.uid} dropped={','.join(dropped)}",
    )
    return jsonify({"dropped": dropped})
