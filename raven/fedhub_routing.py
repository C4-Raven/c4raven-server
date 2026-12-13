"""Per-user routing to Federation Hub partners.

An admin routes chosen local users to chosen partners (the Federation Hub page's
"Users routing" tab). Routing works both ways:

* Out: the bridge tags each outbound event from a routed user with one route token per
  partner it is routed to, and a partner that has routed users only receives events
  carrying its token (its share rule allows just that name).
* In: each routed partner has a hidden SYSTEM group named after its route token whose
  members are its routed users, receive-only (an OUT membership: their devices bind
  "<token>.OUT", and as they have no IN membership their own traffic never goes into the
  group). The bridge delivers that partner's inbound events to this group only.

Users routing is the only way to federate (the old "Fed group" is gone): the bridge sends
nothing from unrouted users and drops inbound events that don't come from a partner with
routed users. So a partner with no routed users shares nothing either way. It has no route
group and keeps the admin's share filter, plus, while any partner has routed users, a block
on ROUTED_MARKER, which every event the bridge sends carries, as defence in depth: routed
users reach only the partners they're routed to (enforce_routing). With no routes anywhere
the policy is left as the admin made it (the bridge sends nothing anyway).
"""

import hashlib
import re

ROUTE_PREFIX = "raven-route-"

# Every outbound event from a routed user also carries this name. While any partner has
# routed users, every partner WITHOUT routed users gets it added to the blocked side of its
# share filter, so routed users reach only the partners they're routed to; with no routes at
# all nothing carries it and nothing blocks it. It shares the route prefix, so it's reserved,
# hidden and dropped inbound wherever route tokens are, but it isn't a partner's token (see
# is_partner_token) and no group is ever named after it.
ROUTED_MARKER = ROUTE_PREFIX + "routed"

_PARTNER_TOKEN_RE = re.compile(r"^" + re.escape(ROUTE_PREFIX) + r"[0-9a-f]{12}$")


def route_token(partner_id):
    """The federateGroups name that lets an event through to ``partner_id``."""
    digest = hashlib.sha256(str(partner_id).encode("utf-8")).hexdigest()
    return ROUTE_PREFIX + digest[:12]


def is_route_token(name):
    """Any name Users routing owns: a partner's route token or ROUTED_MARKER."""
    return isinstance(name, str) and name.startswith(ROUTE_PREFIX)


def is_partner_token(name):
    """A partner's route token (route_token's shape), not ROUTED_MARKER."""
    return isinstance(name, str) and bool(_PARTNER_TOKEN_RE.match(name))


def routed_share(partner_id):
    """The share filter of a partner with routed users: only its route token gets through."""
    return {"type": "allowed", "allowed": [route_token(partner_id)], "disallowed": []}


def is_routed_share(spec, partner_id):
    """Whether a share filter (fedhub_partners.filter_from_rule shape) is exactly the one
    :func:`routed_share` sets for ``partner_id``."""
    if not isinstance(spec, dict) or partner_id is None:
        return False
    return (
        spec.get("type") == "allowed"
        and list(spec.get("allowed") or []) == [route_token(partner_id)]
        and not spec.get("disallowed")
    )


# --- the hub policy ------------------------------------------------------------------------
#
# Every share filter Users routing sets is worked out by enforce_routing, from the whole set
# of routed partners at once, so it's the one place to change if the mechanism changes. Every
# write of the hub policy goes through it (fedhub_partners.apply_policy calls enforce_current;
# the saves that don't activate call it themselves), so a whole-policy save can't undo routing.

FILTER_ALL = "allGroups"
FILTER_ALLOWED = "allowed"
FILTER_DISALLOWED = "disallowed"
FILTER_BOTH = "allowedAndDisallowed"


def _spec(spec):
    spec = spec or {}
    return (
        spec.get("type") or FILTER_ALL,
        list(spec.get("allowed") or []),
        list(spec.get("disallowed") or []),
    )


def with_marker(spec):
    """An admin's share filter for a partner without routed users, made to also block
    ROUTED_MARKER (routed users' traffic) while routes exist. Any other filter type (the
    "none" placeholder) comes back as it is."""
    ftype, allowed, disallowed = _spec(spec)
    if ROUTED_MARKER in disallowed:
        return {"type": ftype, "allowed": allowed, "disallowed": disallowed}
    if ftype == FILTER_ALL:
        return {"type": FILTER_DISALLOWED, "allowed": [], "disallowed": [ROUTED_MARKER]}
    if ftype == FILTER_ALLOWED:
        return {"type": FILTER_BOTH, "allowed": allowed, "disallowed": [ROUTED_MARKER]}
    if ftype in (FILTER_DISALLOWED, FILTER_BOTH):
        return {"type": ftype, "allowed": allowed, "disallowed": disallowed + [ROUTED_MARKER]}
    return {"type": ftype, "allowed": allowed, "disallowed": disallowed}


def without_marker(spec):
    """The admin's own filter: ``spec`` without what :func:`with_marker` added. What the
    partner editor, the overview and the checks show and save."""
    ftype, allowed, disallowed = _spec(spec)
    if ROUTED_MARKER not in disallowed and ROUTED_MARKER not in allowed:
        return {"type": ftype, "allowed": allowed, "disallowed": disallowed}
    allowed = [g for g in allowed if g != ROUTED_MARKER]
    disallowed = [g for g in disallowed if g != ROUTED_MARKER]
    if ftype == FILTER_DISALLOWED and not disallowed:
        return {"type": FILTER_ALL, "allowed": [], "disallowed": []}
    if ftype == FILTER_BOTH and not disallowed:
        return {"type": FILTER_ALLOWED if allowed else FILTER_ALL, "allowed": allowed, "disallowed": []}
    return {"type": ftype, "allowed": allowed, "disallowed": disallowed}


def _left_over_routed_share(spec):
    """A routed share (allowed [one partner's token]) on a partner that has no routed users
    now: its last routed user went while the hub was down, or its id changed. It lets nothing
    through, so it goes back to "allGroups"."""
    ftype, allowed, disallowed = _spec(spec)
    return ftype == FILTER_ALLOWED and len(allowed) == 1 and is_partner_token(allowed[0]) and not disallowed


def enforce_routing(policy, own_uid, routed_partner_ids):
    """The policy with every own -> partner share rule as Users routing needs it.

    ``routed_partner_ids``: the partners with routed users (ids not in the policy are
    ignored). With none, every filter is the admin's again: ROUTED_MARKER is taken off and a
    left-over routed share goes back to "allGroups", as on a hub that never had routing. With
    some, a routed partner's rules become :func:`routed_share` (created if missing) and every
    other partner's existing share rule is the admin's filter :func:`with_marker`.

    Pure: returns ``(new policy, changed)`` with ``policy`` itself untouched. A policy
    without the hub's own CA node comes back unchanged.
    """
    import copy

    from raven import fedhub_partners as fp

    policy = copy.deepcopy(policy)
    own = fp.own_node(policy, own_uid) if own_uid else None
    if own is None:
        return policy, False
    entries = fp.partner_entries(policy, own_uid)
    routed = {e["id"] for e in entries} & set(routed_partner_ids or ())
    changed = False
    for entry in entries:
        for node in fp._entry_nodes(entry):
            rule = fp._rule(policy, own["id"], node["id"])
            current = fp.filter_from_rule(rule) if rule else None
            if entry["id"] in routed:
                wanted = routed_share(entry["id"])
            elif current is None:
                continue
            else:
                wanted = without_marker(current)
                if _left_over_routed_share(wanted):
                    wanted = dict(fp.ALL_GROUPS)
                if routed:
                    wanted = with_marker(wanted)
            if current != wanted:
                fp.set_rule(policy, own, node, wanted)
                changed = True
    return policy, changed


def current_routed_ids():
    """The ids of the partners with routed users, from the database. Outside an app context
    (the pure policy tests) there are none."""
    from flask import has_app_context

    if not has_app_context():
        return set()
    return set(routed_counts())


def enforce_current(policy, own_uid):
    """:func:`enforce_routing` with the routes in the database. Raises PartnerError (nothing
    changed yet) if they can't be read: saving without them would undo routing."""
    import copy

    from flask import has_app_context
    from flask_babel import gettext

    from raven import fedhub_partners as fp

    if not has_app_context():
        # No database to read the routes from: change nothing rather than undo them
        return copy.deepcopy(policy), False
    try:
        routed = current_routed_ids()
    except Exception as e:  # noqa: BLE001
        from raven.extensions import db, logger

        db.session.rollback()
        logger.error(f"Federation Hub: couldn't read the user routes: {e}")
        raise fp.PartnerError(
            "routes_unreadable",
            gettext("Raven couldn't read which users are routed, so the policy wasn't changed. Try again"),
            500,
        ) from e
    return enforce_routing(policy, own_uid, routed)


def apply_routes_to_policy(policy, own_uid, partner_id, has_routes, previous_id=None, routed_ids=None):
    """The policy for routing ``partner_id`` (``has_routes``) or not, with every other
    partner as the routes in the database (or ``routed_ids``) say: :func:`enforce_routing`.
    ``previous_id``: the partner's id before it just changed (no longer counts as routed).

    Returns ``(new policy, changed)`` with ``policy`` itself untouched. Raises PartnerError
    when the partner isn't in the policy, or (only when routing) when the hub's own CA node
    is missing.
    """
    import copy

    from flask_babel import gettext

    from raven import fedhub_partners as fp

    if fp.find_entry(policy, own_uid, partner_id) is None:
        raise fp.PartnerError(
            "not_found", gettext("That partner isn't in the active federation policy"), 404
        )
    if fp.own_node(policy, own_uid) is None:
        if has_routes:
            raise fp.PartnerError(
                "own_ca_missing",
                gettext("This hub's own CA isn't in the active policy. Use Repair first"),
                409,
            )
        return copy.deepcopy(policy), False
    routed = set(current_routed_ids() if routed_ids is None else routed_ids)
    routed.discard(partner_id)
    if previous_id is not None:
        routed.discard(previous_id)
    if has_routes:
        routed.add(partner_id)
    return enforce_routing(policy, own_uid, routed)


def share_drift(policy, own_uid, routed_partner_ids):
    """Ids of the partners whose share rules aren't what :func:`enforce_routing` would make
    them while routes exist (e.g. the policy was edited in the hub's own console). Empty
    when no partner in the policy has routed users."""
    from raven import fedhub_partners as fp

    own = fp.own_node(policy, own_uid) if (policy and own_uid) else None
    if own is None:
        return set()
    entries = fp.partner_entries(policy, own_uid)
    if not {e["id"] for e in entries} & set(routed_partner_ids or ()):
        return set()
    enforced, changed = enforce_routing(policy, own_uid, routed_partner_ids)
    if not changed:
        return set()
    enforced_own = fp.own_node(enforced, own_uid)
    drift = set()
    for entry in entries:
        for node in fp._entry_nodes(entry):
            before = fp._rule(policy, own["id"], node["id"])
            after = fp._rule(enforced, enforced_own["id"], node["id"])
            if (fp.filter_from_rule(before) if before else None) != (fp.filter_from_rule(after) if after else None):
                drift.add(entry["id"])
    return drift


# --- the database -------------------------------------------------------------------------
#
# These only stage changes in db.session: the caller commits once the hub has the policy, or
# rolls back when it doesn't.


def _model():
    from raven.models.FederationUserRoute import FederationUserRoute

    return FederationUserRoute


def routes_by_user():
    """{user_id: [partner_id, ...]} for every route."""
    from raven.extensions import db

    Route = _model()
    out = {}
    for user_id, partner_id in db.session.query(Route.user_id, Route.partner_id).order_by(Route.id):
        out.setdefault(user_id, []).append(partner_id)
    return out


def routed_counts():
    """{partner_id: number of routed users}."""
    from sqlalchemy import func

    from raven.extensions import db

    Route = _model()
    rows = db.session.query(Route.partner_id, func.count(Route.id)).group_by(Route.partner_id)
    return {partner_id: count for partner_id, count in rows}


def routed_user_ids(partner_id):
    from raven.extensions import db

    Route = _model()
    return sorted(
        uid for (uid,) in db.session.query(Route.user_id).filter(Route.partner_id == partner_id)
    )


def set_partner_routes(partner_id, user_ids):
    """Replaces the partner's routed users and syncs its route group (staged, not committed)."""
    from raven.extensions import db

    Route = _model()
    wanted = set(user_ids)
    existing = {
        r.user_id: r for r in db.session.query(Route).filter(Route.partner_id == partner_id)
    }
    for user_id, row in existing.items():
        if user_id not in wanted:
            db.session.delete(row)
    for user_id in sorted(wanted - set(existing)):
        db.session.add(Route(user_id=user_id, partner_id=partner_id))
    db.session.flush()
    sync_route_group(partner_id, wanted)


def delete_partner_routes(partner_id):
    """Forgets a partner's routes and drops its route group (staged)."""
    from raven.extensions import db

    Route = _model()
    db.session.query(Route).filter(Route.partner_id == partner_id).delete(synchronize_session=False)
    delete_route_group(partner_id)


def rename_partner_routes(old_id, new_id):
    """Moves routes, and the route group, to a partner's new id, merging with any already
    there (staged)."""
    from raven.extensions import db

    if old_id == new_id:
        return
    Route = _model()
    users = set(routed_user_ids(old_id)) | set(routed_user_ids(new_id))
    db.session.query(Route).filter(Route.partner_id.in_([old_id, new_id])).delete(
        synchronize_session=False
    )
    db.session.flush()
    for user_id in sorted(users):
        db.session.add(Route(user_id=user_id, partner_id=new_id))
    db.session.flush()

    # Keep the old group (and its bit position) under the new name when there's no new one yet
    old_group, new_group = _route_group(old_id), _route_group(new_id)
    if old_group is not None and new_group is None and users:
        old_group.name = route_token(new_id)
        db.session.flush()
    else:
        delete_route_group(old_id)
    sync_route_group(new_id, users)


def forget_user(user_id):
    """Drops a user's routes ahead of deleting the user (staged; the foreign key cascades too,
    but the partners left without routed users need their route group dropped and, once
    committed, their share filter put back: see federation_hub_api.release_unrouted_partners).
    Returns those partners' ids."""
    from raven.extensions import db

    Route = _model()
    partners = sorted(
        {pid for (pid,) in db.session.query(Route.partner_id).filter(Route.user_id == user_id)}
    )
    if not partners:
        return []
    db.session.query(Route).filter(Route.user_id == user_id).delete(synchronize_session=False)
    db.session.flush()
    emptied = []
    for partner_id in partners:
        users = routed_user_ids(partner_id)
        sync_route_group(partner_id, users)
        if not users:
            emptied.append(partner_id)
    return emptied


def _rabbit_connection():
    import pika
    from flask import current_app as app

    credentials = pika.PlainCredentials(
        app.config.get("RAVEN_RABBITMQ_USERNAME"), app.config.get("RAVEN_RABBITMQ_PASSWORD")
    )
    return pika.BlockingConnection(
        pika.ConnectionParameters(host=app.config.get("RAVEN_RABBITMQ_SERVER_ADDRESS"), credentials=credentials)
    )


def _publish_control(uids, body_fn):
    """Publishes ``body_fn(uid)`` on the eud_control exchange to each device's live connection,
    over a connection of its own. Raises if RabbitMQ can't be reached or a publish fails."""
    import pika

    connection = _rabbit_connection()
    try:
        channel = connection.channel()
        # Must match the declaration everywhere else or the broker refuses it (406)
        channel.exchange_declare("eud_control", durable=True, exchange_type="direct")
        for uid in uids:
            channel.basic_publish(
                exchange="eud_control",
                routing_key=uid,
                body=body_fn(uid),
                properties=pika.BasicProperties(expiration=BIND_REQUEST_TTL_MS),
            )
    finally:
        try:
            connection.close()
        except Exception:  # noqa: BLE001
            pass


def unbind_request(uid, partner_id):
    """The eud_control message asking the live connection of device ``uid`` to unbind the route
    group's key (EudHandler._unbind_route_group)."""
    import json

    return json.dumps({"action": "unbind_route", "uid": uid, "key": f"{route_token(partner_id)}.OUT"})


def disconnect_request(uid, partner_id):
    """The eud_control message disconnecting device ``uid`` after it drops the route group's key
    (so it reconnects without it)."""
    import json

    return json.dumps({"action": "disconnect", "uid": uid, "unbind_route": f"{route_token(partner_id)}.OUT"})


def unbind_route(user_ids, partner_id):
    """Stops the devices of ``user_ids`` receiving ``partner_id``'s data now (they re-read their
    groups when they reconnect anyway). Fails closed, in steps, each with its own RabbitMQ
    connection:

    1. unbind each device's queue from the route group's key, as the Groups page does for a
       removed member (group_policy.unbind_euds);
    2. for any device that couldn't be unbound, ask its live connection to unbind it itself
       (an "unbind_route" eud_control message, EudHandler._unbind_route_group);
    3. if that can't be sent, ask its live connection to disconnect (dropping the binding
       first), so the device reconnects without it.

    Returns True when every device was unbound or asked to be; False (logged as an error naming
    the users and the partner) when even step 3 failed or the devices couldn't be read. Users
    just routed are bound by :func:`bind_route`."""
    if not user_ids:
        return True
    from sqlalchemy import select

    from raven.extensions import db, logger
    from raven.models.EUD import EUD

    key = f"{route_token(partner_id)}.OUT"
    users = ", ".join(str(u) for u in sorted(user_ids))
    try:
        uids = list(db.session.execute(select(EUD.uid).where(EUD.user_id.in_(list(user_ids)))).scalars())
    except Exception as e:  # noqa: BLE001
        db.session.rollback()
        logger.error(
            f"Federation Hub routing: couldn't read the devices of users {users} to stop partner "
            f"{partner_id}'s data reaching them ({key}); they keep receiving it until they reconnect: {e}"
        )
        return False
    if not uids:
        return True

    failed = []
    try:
        connection = _rabbit_connection()
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Federation Hub routing: couldn't reach RabbitMQ to unbind {key}: {e}")
        failed = list(uids)
    else:
        try:
            for uid in uids:
                # A channel per device: a queue that's gone closes the channel it was asked on
                try:
                    channel = connection.channel()
                except Exception as e:  # noqa: BLE001
                    logger.warning(f"Federation Hub routing: couldn't unbind {uid} from {key}: {e}")
                    failed.append(uid)
                    continue
                try:
                    try:
                        channel.queue_declare(queue=uid, passive=True)
                    except Exception as e:  # noqa: BLE001 -- no queue: nothing bound
                        logger.debug(f"Federation Hub routing: {uid} has no queue to unbind from {key}: {e}")
                        continue
                    try:
                        channel.queue_unbind(exchange="groups", queue=uid, routing_key=key)
                    except Exception as e:  # noqa: BLE001
                        logger.warning(f"Federation Hub routing: couldn't unbind {uid} from {key}: {e}")
                        failed.append(uid)
                finally:
                    try:
                        if channel.is_open:
                            channel.close()
                    except Exception:  # noqa: BLE001
                        pass
        finally:
            try:
                connection.close()
            except Exception:  # noqa: BLE001
                pass
    if not failed:
        return True

    try:
        _publish_control(failed, lambda uid: unbind_request(uid, partner_id))
        logger.warning(
            f"Federation Hub routing: asked the live connections of {', '.join(failed)} to unbind {key} themselves"
        )
        return True
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Federation Hub routing: couldn't ask {', '.join(failed)} to unbind {key}: {e}")
    try:
        _publish_control(failed, lambda uid: disconnect_request(uid, partner_id))
        logger.warning(
            f"Federation Hub routing: disconnecting {', '.join(failed)} so they stop receiving partner "
            f"{partner_id}'s data ({key})"
        )
        return True
    except Exception as e:  # noqa: BLE001
        logger.error(
            f"Federation Hub routing: couldn't stop partner {partner_id}'s data reaching devices "
            f"{', '.join(failed)} of users {users} (unbind, unbind request and disconnect all failed: {e}). "
            "They keep receiving it until they reconnect"
        )
        return False


# How long a bind request waits for a connected device's handler; one that nobody consumes in
# that time is dropped (a device that connects later reads its groups itself)
BIND_REQUEST_TTL_MS = "10000"


def bind_request(uid, partner_id):
    """The eud_control message asking the live connection of device ``uid`` to bind the route
    group's key (see EudHandler.on_control_message)."""
    import json

    return json.dumps({"action": "bind_route", "uid": uid, "key": f"{route_token(partner_id)}.OUT"})


def bind_route(user_ids, partner_id):
    """Starts the connected devices of ``user_ids`` receiving ``partner_id``'s data now, not at
    their next reconnect.

    Unlike :func:`unbind_route` this doesn't bind the queues itself: a device's queue outlives
    its connection, and a binding its handler doesn't know about isn't removed when the device
    disconnects, so the partner's data would pile up in the queue of a device that's offline.
    Instead each device's live connection (if any) is asked over the eud_control exchange, the
    channel used for supersede/disconnect, to bind the key itself, which it then unbinds when
    the device disconnects. Idempotent (binding twice is a no-op). Best effort: returns False if
    RabbitMQ couldn't be reached; the devices still bind when they reconnect."""
    if not user_ids:
        return True
    import pika
    from flask import current_app as app
    from sqlalchemy import select

    from raven.extensions import db, logger
    from raven.models.EUD import EUD

    key = f"{route_token(partner_id)}.OUT"
    connection = None
    try:
        try:
            uids = list(db.session.execute(select(EUD.uid).where(EUD.user_id.in_(list(user_ids)))).scalars())
        except Exception:
            db.session.rollback()
            raise
        if not uids:
            return True
        credentials = pika.PlainCredentials(
            app.config.get("RAVEN_RABBITMQ_USERNAME"), app.config.get("RAVEN_RABBITMQ_PASSWORD")
        )
        connection = pika.BlockingConnection(
            pika.ConnectionParameters(host=app.config.get("RAVEN_RABBITMQ_SERVER_ADDRESS"), credentials=credentials)
        )
        channel = connection.channel()
        # Must match the declaration everywhere else or the broker refuses it (406)
        channel.exchange_declare("eud_control", durable=True, exchange_type="direct")
        for uid in uids:
            channel.basic_publish(
                exchange="eud_control",
                routing_key=uid,
                body=bind_request(uid, partner_id),
                properties=pika.BasicProperties(expiration=BIND_REQUEST_TTL_MS),
            )
        return True
    except Exception as e:  # noqa: BLE001 -- best effort
        logger.warning(f"Federation Hub routing: couldn't ask connected devices to bind {key}: {e}")
        return False
    finally:
        if connection is not None:
            try:
                connection.close()
            except Exception:  # noqa: BLE001
                pass


# --- the route groups (inbound) ---------------------------------------------------------------

ROUTE_GROUP_DESCRIPTION = "Federation Hub user routing (managed on the Federation Hub page)"


def _route_group(partner_id):
    from sqlalchemy import select

    from raven.extensions import db
    from raven.models.Group import Group

    return (
        db.session.execute(select(Group).filter_by(name=route_token(partner_id))).scalars().first()
    )


def sync_route_group(partner_id, user_ids):
    """Makes the partner's route group hold exactly ``user_ids``, each with one receive-only
    (OUT) membership. No users: the group goes. Staged."""
    from raven.extensions import db
    from raven.models.Group import Group, GroupTypeEnum
    from raven.models.GroupUser import GroupUser

    wanted = set(user_ids)
    if not wanted:
        delete_route_group(partner_id)
        return None
    group = _route_group(partner_id)
    if group is None:
        group = Group()
        group.name = route_token(partner_id)
        group.type = GroupTypeEnum.SYSTEM
        group.description = ROUTE_GROUP_DESCRIPTION
        group.default_access = Group.OUT
        group.auto_join = False
        # Admins can't edit its members on the Groups page (it's hidden there too)
        group.locked = True
        db.session.add(group)
        db.session.flush()
    rows = db.session.query(GroupUser).filter(GroupUser.group_id == group.id).all()
    have = set()
    for row in rows:
        if row.direction != Group.OUT or row.user_id not in wanted:
            db.session.delete(row)
        else:
            have.add(row.user_id)
            row.enabled = True
            row.expires_at = None
    for user_id in sorted(wanted - have):
        db.session.add(
            GroupUser(user_id=user_id, group_id=group.id, direction=Group.OUT, enabled=True)
        )
    db.session.flush()
    return group


def delete_route_group(partner_id):
    """Drops the partner's route group and its memberships, if it has one. Staged."""
    from raven.extensions import db
    from raven.models.GroupUser import GroupUser

    group = _route_group(partner_id)
    if group is None:
        return
    db.session.query(GroupUser).filter(GroupUser.group_id == group.id).delete(
        synchronize_session=False
    )
    db.session.delete(group)
    db.session.flush()


ROUTING_DRIFT = "routing_not_applied"
# A partner nobody is routed to: it shares nothing either way. Information, not a fault.
NO_USERS_ROUTED = "no_users_routed"


def annotate_partners(partners, policy=None, own_uid=None):
    """Adds ``routed_users`` (count) to each partner dict from fedhub_partners.build_partner.
    Given the policy they came from, also flags ROUTING_DRIFT on partners whose share rule
    isn't what Users routing set (see :func:`share_drift`). Never raises: a missing table just
    reads as no routes."""
    try:
        counts = routed_counts()
    except Exception:
        from raven.extensions import db, logger

        db.session.rollback()
        logger.exception("Federation Hub: couldn't read user routes")
        counts = {}
    try:
        drift = share_drift(policy, own_uid, set(counts)) if counts else set()
    except Exception:  # noqa: BLE001 -- a strange policy mustn't break the overview
        from raven.extensions import logger

        logger.exception("Federation Hub: couldn't compare the policy with the user routes")
        drift = set()
    for partner in partners:
        partner["routed_users"] = counts.get(partner.get("id"), 0)
        if partner.get("id") in drift and isinstance(partner.get("problems"), list):
            partner["problems"].append(ROUTING_DRIFT)
        # Users routing is the only thing that federates: a partner with no routed users shares
        # nothing either way whatever its filters say, so they're no problem (the overview
        # shows routed_users == 0 as information instead)
        problems = partner.get("problems")
        if not partner["routed_users"] and isinstance(problems, list):
            if "filter_not_all_groups" in problems:
                problems.remove("filter_not_all_groups")
            # Information only (not in fedhub_partners.ERROR_PROBLEMS): it shares nothing yet
            if NO_USERS_ROUTED not in problems:
                problems.append(NO_USERS_ROUTED)
    return partners
