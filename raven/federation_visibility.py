"""Who may see data that came in from a Federation Hub partner.

Federation is routing-only (raven/fedhub_routing.py): what partner P sends is delivered live
only to P's route group, whose OUT members are the users routed to P. The stored copies
(federated EUDs and their points, markers, alerts, CASEVACs, R&B lines, CoT and video feeds)
follow the same rule wherever they're listed:

* web administrators (administrator or admin_viewer, signed in on the web) see everything;
* anyone else sees P's rows only while they're an active member of P's route group;
* a federated row whose partner can't be worked out (hub down or not set up, partner gone)
  is hidden from everyone but those admins (fail closed).

A row is federated when the EUD that sent it has ``federated_from`` (the Federation Hub
provenance id the bridge stored). The partner is found the way the bridge finds it: the
provenance id is the remoteServerId of one of the partner's hub connections
(raven.fedhub_names.lookup, which also matches a partner hub that restarted).

Local rows are never affected. Every filter is SQL, so paginated totals stay right.
"""

import threading
import time

from sqlalchemy import and_, exists, false, or_, select
from sqlalchemy.orm import aliased

from raven import fedhub_names
from raven.fedhub_routing import is_partner_token, route_token

# Socket.IO room of the web administrators: federated items are pushed only there
ADMIN_ROOM = "raven-admins"
ADMIN_ROLES = ("administrator", "admin_viewer")

# How long the hub's "which partner is this server id" answer is reused after a success /
# failure (the same as raven.fedhub_names)
TTL_SECONDS = 60
FAILURE_TTL_SECONDS = 30
_MAX_REMEMBERED = 1000

_lock = threading.Lock()
_state = {"at": None, "ok": False, "own_hub_id": None, "ids": {}}


def reset():
    """Forget the cached hub answer (tests)."""
    with _lock:
        _state.update(at=None, ok=False, own_hub_id=None, ids={})


# --- provenance id -> partner id -------------------------------------------------------------


def partner_ids_from_hub(request):
    """``(own hub id, {remoteServerId: partner id})`` from the hub's live state, keyed to the
    partner ids routes are stored under (as the bridge's _fetch_partner_ids_by_server). Raises
    on any hub failure."""
    from raven import fedhub_partners as fp

    config = fedhub_names._get(request, "/getBrokerConfig") or {}
    known = fedhub_names._get(request, "/getKnownCaGroups") or []
    policy = fedhub_names._get(request, "/getActivePolicy", missing_ok=True) or {}
    connections = fedhub_names._get(request, "/getActiveConnections") or []
    own = fp.own_ca(known)
    partners, _, _ = fp.build_partners(
        policy if isinstance(policy.get("policy"), dict) else {},
        own["uid"] if own else None, known, connections, {}, None,
    )
    by_server = {}
    for partner in partners:
        for conn in partner.get("connections") or []:
            server_id = conn.get("remoteServerId")
            if server_id and partner.get("id"):
                by_server[server_id] = partner["id"]
    return config.get("id") or None, by_server


def _hub_snapshot():
    """The cached ``(own hub id, {remoteServerId: partner id})``. Never raises: no hub, or a
    hub that's down, gives what was learnt before (or nothing)."""
    if not fedhub_names._enabled():
        return None, {}
    now = time.monotonic()
    with _lock:
        at = _state["at"]
        ttl = TTL_SECONDS if _state["ok"] else FAILURE_TTL_SECONDS
        if at is None or now - at >= ttl:
            try:
                own_hub_id, ids = partner_ids_from_hub(fedhub_names._default_request_factory())
            except Exception:  # noqa: BLE001 -- unknown partners stay hidden (fail closed)
                _state.update(at=now, ok=False)
            else:
                remembered = dict(_state["ids"])
                remembered.update(ids)
                if len(remembered) > _MAX_REMEMBERED:
                    remembered = ids
                _state.update(at=now, ok=True, own_hub_id=own_hub_id or _state["own_hub_id"], ids=remembered)
        return _state["own_hub_id"], dict(_state["ids"])


def partner_of(provenance_id, snapshot=None):
    """The id of the partner a ``federated_from`` provenance id names, or None."""
    if not provenance_id:
        return None
    own_hub_id, ids = snapshot if snapshot is not None else _hub_snapshot()
    return fedhub_names.lookup(provenance_id, ids, own_hub_id)


# --- who sees what ---------------------------------------------------------------------------


def sees_everything(user):
    """A web administrator (full or read-only)."""
    try:
        return bool(
            user is not None
            and getattr(user, "is_authenticated", False)
            and any(user.has_role(role) for role in ADMIN_ROLES)
        )
    except Exception:  # noqa: BLE001
        return False


def routed_tokens(user):
    """The route groups (partner route tokens) ``user`` is an active OUT member of."""
    from raven.extensions import db
    from raven.group_isolation import _membership_group_ids
    from raven.models.Group import Group

    if user is None or getattr(user, "id", None) is None:
        return set()
    names = db.session.execute(
        select(Group.name).where(Group.id.in_(_membership_group_ids(user, Group.OUT)))
    ).scalars()
    return {name for name in names if is_partner_token(name)}


def visible_provenances(user):
    """The ``federated_from`` values whose rows ``user`` may see: those of the partners they're
    routed to. Every other federated row is hidden from them."""
    from raven.extensions import db
    from raven.models.EUD import EUD

    tokens = routed_tokens(user)
    if not tokens:
        return set()
    provenances = db.session.execute(
        select(EUD.federated_from).where(EUD.federated_from.isnot(None)).distinct()
    ).scalars().all()
    if not provenances:
        return set()
    snapshot = _hub_snapshot()
    allowed = set()
    for provenance_id in provenances:
        partner_id = partner_of(provenance_id, snapshot)
        if partner_id is not None and route_token(partner_id) in tokens:
            allowed.add(provenance_id)
    return allowed


class Visibility:
    """What one caller may see of federated rows: ``all`` (web admins) or the provenance ids
    of the partners they're routed to (``allowed``)."""

    def __init__(self, all_rows, allowed=frozenset()):
        self.all = bool(all_rows)
        self.allowed = frozenset(allowed)

    def hidden_eud_uids(self):
        """A select of the uids of the federated EUDs this caller mustn't see."""
        from raven.models.EUD import EUD as EUDModel

        EUD = aliased(EUDModel)  # noqa: N806 -- the outer query may join EUD itself
        query = select(EUD.uid).where(EUD.federated_from.isnot(None))
        if self.allowed:
            query = query.where(EUD.federated_from.notin_(sorted(self.allowed)))
        return query.correlate(None)

    def eud_clause(self):
        """Filter for EUD rows, or None when nothing is hidden."""
        from raven.models.EUD import EUD

        if self.all:
            return None
        if not self.allowed:
            return EUD.federated_from.is_(None)
        return or_(EUD.federated_from.is_(None), EUD.federated_from.in_(sorted(self.allowed)))

    def sender_clause(self, column):
        """Filter for rows whose sending device's uid is in ``column`` (NULL: local)."""
        if self.all:
            return None
        return or_(column.is_(None), column.notin_(self.hidden_eud_uids()))

    def marker_clause(self):
        """Filter for markers: hidden when the CoT or the point that stored them came from a
        hidden device."""
        from raven.models.CoT import CoT
        from raven.models.Marker import Marker
        from raven.models.Point import Point

        if self.all:
            return None
        # Aliased: the outer query may join CoT / Point itself (map_state does)
        cot, point = aliased(CoT), aliased(Point)
        hidden = self.hidden_eud_uids()
        return and_(
            ~exists().where(cot.id == Marker.cot_id, cot.sender_uid.in_(hidden)),
            ~exists().where(point.id == Marker.point_id, point.device_uid.in_(hidden)),
        )

    def video_clause(self):
        """Filter for video feeds: hidden when their CoT came from a hidden device, or when they
        were stored for the Federation Hub account with no visible sender to put them down to."""
        from flask import current_app

        from raven.models.CoT import CoT as CoTModel
        from raven.models.VideoStream import VideoStream

        if self.all:
            return None
        CoT = aliased(CoTModel)  # noqa: N806 -- the outer query may join CoT itself
        hidden = self.hidden_eud_uids()
        clause = ~exists().where(CoT.id == VideoStream.cot_id, CoT.sender_uid.in_(hidden))
        federate = current_app.config.get("RAVEN_FEDHUB_FEDERATE_USERNAME")
        if federate:
            from raven.models.EUD import EUD

            visible_sender = exists().where(
                CoT.id == VideoStream.cot_id,
                EUD.uid == CoT.sender_uid,
                EUD.federated_from.in_(sorted(self.allowed)) if self.allowed else false(),
            )
            clause = and_(
                clause,
                or_(VideoStream.username.is_(None), VideoStream.username != federate, visible_sender),
            )
        return clause

    def can_see_eud(self, eud):
        if eud is None:
            return False
        return self.all or not eud.federated_from or eud.federated_from in self.allowed

    @staticmethod
    def apply(query, clause):
        return query if clause is None else query.filter(clause)


def for_user(user, web=True):
    """The Visibility of ``user``. ``web``: the caller is signed in on the web (only there do
    administrators see everything; a device sees what its user is routed to)."""
    if web and sees_everything(user):
        return Visibility(True)
    try:
        return Visibility(False, visible_provenances(user))
    except Exception:  # noqa: BLE001 -- can't tell: show no federated rows (fail closed)
        from raven.extensions import db, logger

        db.session.rollback()
        logger.exception("Couldn't work out which federated data a user may see")
        return Visibility(False)


def for_request():
    """The Visibility of the caller of this request (web session, API token or client
    certificate), worked out once per request."""
    from flask import g, has_request_context

    if has_request_context():
        cached = getattr(g, "_federation_visibility", None)
        if cached is not None:
            return cached
    user, web = _caller()
    visibility = for_user(user, web=web)
    if has_request_context():
        g._federation_visibility = visibility
    return visibility


def _caller():
    """``(user or None, whether it's a signed-in web user)``."""
    try:
        from flask_login import current_user

        if current_user and current_user.is_authenticated:
            return current_user, True
    except Exception:  # noqa: BLE001
        pass
    try:
        from raven.marti_auth import marti_caller

        ok, user = marti_caller()
        return (user if ok else None), False
    except Exception:  # noqa: BLE001
        return None, False


# --- Socket.IO -------------------------------------------------------------------------------


def is_federated_payload(data):
    """Whether a Socket.IO payload is about a federated device (an EUD's to_json, or an item
    that carries its sender's EUD)."""
    if not isinstance(data, dict):
        return False
    if data.get("federated_from"):
        return True
    eud = data.get("eud")
    return isinstance(eud, dict) and bool(eud.get("federated_from"))


def emit_kwargs(federated):
    """Extra socketio.emit arguments: federated items go to the admin room only."""
    return {"to": ADMIN_ROOM} if federated else {}
