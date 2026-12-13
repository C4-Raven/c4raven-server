"""federation_user_routes: local users routed to Federation Hub partners

One row per (user, partner) an admin routed on the Federation Hub page's "Users routing" tab
(raven/fedhub_routing.py).

Users routing replaces the old Federation Hub group ("Fed group", or RAVEN_FEDHUB_FEDERATE_GROUP
if it was renamed), so this revision also retires that group, once (retire_federate_group). A
group of that name an admin creates later is an ordinary group and stays.

Revision ID: c5f1a7d93e20
Revises: b7d3e5a1c2f4
Create Date: 2026-12-09 00:00:00.000000

"""

import logging
import os
from datetime import datetime, timezone

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision = "c5f1a7d93e20"
down_revision = "b7d3e5a1c2f4"
branch_labels = None
depends_on = None

log = logging.getLogger("alembic.runtime.migration")

# The old group's default name, and the account inbound federated CoT is attributed to
LEGACY_FEDERATE_GROUP = "Fed group"
LEGACY_FEDERATE_USERNAME = "Server"
# The prefix of every name Users routing owns (raven.fedhub_routing.ROUTE_PREFIX)
_ROUTE_PREFIX = "raven-route-"

KEPT_DESCRIPTION = (
    "Was the Federation Hub group. It no longer federates (Federation Hub > Users routing "
    "does); kept so members who had no other group don't fall back to __ANON__. Move them "
    "to other groups, then delete it"
)

_groups = sa.table(
    "groups",
    sa.column("id", sa.Integer),
    sa.column("name", sa.String),
    sa.column("type", sa.String),
    sa.column("description", sa.String),
    sa.column("locked", sa.Boolean),
    sa.column("auto_join", sa.Boolean),
)
_groups_users = sa.table(
    "groups_users",
    sa.column("user_id", sa.Integer),
    sa.column("group_id", sa.Integer),
    sa.column("direction", sa.String),
    sa.column("enabled", sa.Boolean),
)
_groups_missions = sa.table("groups_missions", sa.column("group_id", sa.Integer))
_data_packages_groups = sa.table("data_packages_groups", sa.column("group_id", sa.Integer))
_users = sa.table("user", sa.column("id", sa.Integer), sa.column("username", sa.String))
_audit_events = sa.table(
    "audit_events",
    sa.column("timestamp", sa.DateTime),
    sa.column("category", sa.String),
    sa.column("action", sa.String),
    sa.column("username", sa.String),
    sa.column("success", sa.Boolean),
    sa.column("details", sa.Text),
    sa.column("summary", sa.String),
)


def _setting(key, default):
    """A setting from the Flask app running the upgrade (the server at startup), else the
    environment (as DefaultConfig reads it), else ``default``."""
    try:
        from flask import current_app, has_app_context

        if has_app_context():
            value = current_app.config.get(key)
            if value:
                return value
    except Exception:  # noqa: BLE001 -- no Flask app: fall back to the environment
        pass
    return os.getenv(key) or default


def _left_without_groups(conn, group_id, skip_user_ids):
    """Usernames that would be left with no group of their own if the group went: an enabled
    IN membership in it and no other enabled IN membership (cot_parser.route_cot would publish
    their events to __ANON__), or an OUT membership in it and no other OUT membership
    (EudHandler._out_group_keys would bind __ANON__). Route groups don't exist yet."""
    gu, other = _groups_users, _groups_users.alias("other")

    def lonely(direction, enabled_only):
        mine = [gu.c.group_id == group_id, gu.c.direction == direction]
        theirs = [other.c.user_id == gu.c.user_id, other.c.group_id != group_id, other.c.direction == direction]
        if enabled_only:
            mine.append(gu.c.enabled == sa.true())
            theirs.append(other.c.enabled == sa.true())
        query = sa.select(gu.c.user_id).where(*mine, ~sa.exists().where(*theirs))
        return {row[0] for row in conn.execute(query)}

    user_ids = (lonely("IN", True) | lonely("OUT", False)) - set(skip_user_ids)
    if not user_ids:
        return []
    rows = conn.execute(sa.select(_users.c.username).where(_users.c.id.in_(sorted(user_ids))))
    return sorted(row[0] for row in rows)


def _free_name(conn, base):
    name, n = base, 1
    while conn.execute(sa.select(_groups.c.id).where(_groups.c.name == name)).first() is not None:
        n += 1
        name = f"{base} {n}"
    return name


def retire_federate_group(conn=None):
    """Retires the old Federation Hub group, the SYSTEM group named RAVEN_FEDHUB_FEDERATE_GROUP
    ("Fed group"); never __ANON__ or a name Users routing owns. Runs once, as part of this
    revision. Its members are no longer federated until an admin routes them.

    * Usually it's deleted with its memberships and its mission and data package links.
    * If deleting it would leave a member (other than the Federation Hub account) with no group
      of their own, so that their devices would start sending to and reading __ANON__ (everyone
      anonymous, plain TCP clients included), it's kept instead, renamed "<name> (removed)", as
      an ordinary group with no federation meaning: its members see each other as before. Each
      such user is logged and recorded in the security audit trail, for an admin to regroup.

    Returns what happened: "none", "deleted" or the kept group's new name."""
    conn = conn if conn is not None else op.get_bind()
    name = _setting("RAVEN_FEDHUB_FEDERATE_GROUP", LEGACY_FEDERATE_GROUP)
    if not isinstance(name, str) or name == "__ANON__" or name.startswith(_ROUTE_PREFIX):
        return "none"
    row = conn.execute(
        sa.select(_groups.c.id).where(_groups.c.name == name, _groups.c.type == "SYSTEM")
    ).first()
    if row is None:
        return "none"
    group_id = row[0]

    # The Federation Hub account is in no group now: its memberships don't count and go
    federate_username = _setting("RAVEN_FEDHUB_FEDERATE_USERNAME", LEGACY_FEDERATE_USERNAME)
    federate_ids = [
        r[0] for r in conn.execute(sa.select(_users.c.id).where(_users.c.username == federate_username))
    ]
    stranded = _left_without_groups(conn, group_id, federate_ids)
    if federate_ids:
        conn.execute(
            sa.delete(_groups_users).where(
                _groups_users.c.group_id == group_id, _groups_users.c.user_id.in_(federate_ids)
            )
        )

    if not stranded:
        conn.execute(sa.delete(_groups_users).where(_groups_users.c.group_id == group_id))
        conn.execute(sa.delete(_groups_missions).where(_groups_missions.c.group_id == group_id))
        conn.execute(sa.delete(_data_packages_groups).where(_data_packages_groups.c.group_id == group_id))
        conn.execute(sa.delete(_groups).where(_groups.c.id == group_id))
        log.warning(
            f"Removed the old Federation Hub group '{name}': Users routing replaces it. Nothing is "
            "federated until an administrator routes users on Federation Hub > Users routing"
        )
        return "deleted"

    new_name = _free_name(conn, f"{name} (removed)")
    conn.execute(
        sa.update(_groups)
        .where(_groups.c.id == group_id)
        # Unlocked, so admins can move its members on the Groups page; no new accounts join it
        .values(name=new_name, description=KEPT_DESCRIPTION, locked=False, auto_join=False)
    )
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    details = (
        f"The old Federation Hub group '{name}' was this account's only group. It was kept as "
        f"'{new_name}', which no longer federates, so the account doesn't fall back to __ANON__. "
        "Move it to another group, or route it on Federation Hub > Users routing"
    )
    conn.execute(
        sa.insert(_audit_events),
        [
            {
                "timestamp": now,
                "category": "group_admin",
                "action": "federate_group_kept",
                "username": username,
                "success": True,
                "details": details,
                "summary": f"Kept in group: {new_name}"[:255],
            }
            for username in stranded
        ],
    )
    log.warning(
        f"The old Federation Hub group '{name}' no longer federates (Users routing replaces it) and "
        f"was renamed '{new_name}' instead of deleted, because it's the only group of: "
        f"{', '.join(stranded)}. Deleting it would make their devices send to and read __ANON__. "
        "Move them to other groups, then delete it. Nothing is federated until an administrator "
        "routes users on Federation Hub > Users routing"
    )
    return new_name


def upgrade():
    op.create_table(
        "federation_user_routes",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("partner_id", sa.String(length=512), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"], ["user.id"], name="federation_user_routes_user", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="federation_user_routes_pkey"),
        sa.UniqueConstraint("user_id", "partner_id", name="uq_federation_user_route"),
    )
    with op.batch_alter_table("federation_user_routes", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_federation_user_routes_partner_id"), ["partner_id"], unique=False
        )
        batch_op.create_index(
            batch_op.f("ix_federation_user_routes_user_id"), ["user_id"], unique=False
        )
    retire_federate_group()


def downgrade():
    # The old Federation Hub group isn't put back: an admin can create a group again
    with op.batch_alter_table("federation_user_routes", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_federation_user_routes_user_id"))
        batch_op.drop_index(batch_op.f("ix_federation_user_routes_partner_id"))
    op.drop_table("federation_user_routes")
