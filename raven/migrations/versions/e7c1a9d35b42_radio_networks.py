"""radio_networks, eud_connect_events and the euds columns of the Network page

radio_networks holds the address ranges IP radios hand out (edited on the Network page). euds
gains last_ip (admin-only), connected_since, msg_rate_per_min and radio_network_id;
eud_connect_events keeps the last hour of new connections per device.

Safe to run over a database that already has some of these tables, columns or indexes (a test
box that ran the unreleased build, or a partly applied offline install): what exists is kept.

Revision ID: e7c1a9d35b42
Revises: c3a8f1d6e2b9
Create Date: 2026-12-11 00:00:00.000000

"""

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = "e7c1a9d35b42"
down_revision = "c3a8f1d6e2b9"
branch_labels = None
depends_on = None

_FK = "euds_radio_network_id"
_EVENT_INDEXES = (("ix_eud_connect_events_eud_uid", "eud_uid"), ("ix_eud_connect_events_at", "at"))
_EUD_COLUMNS = (
    ("last_ip", lambda: sa.String(length=64)),
    ("connected_since", lambda: sa.DateTime(timezone=True)),
    ("msg_rate_per_min", sa.Float),
    ("radio_network_id", sa.Integer),
)


def _inspector():
    return sa.inspect(op.get_bind())


def _euds_fk_exists(inspector):
    return any(
        fk.get("name") == _FK or fk.get("constrained_columns") == ["radio_network_id"]
        for fk in inspector.get_foreign_keys("euds")
    )


def upgrade():
    inspector = _inspector()
    tables = set(inspector.get_table_names())
    if "radio_networks" not in tables:
        op.create_table(
            "radio_networks",
            sa.Column("id", sa.Integer(), nullable=False),
            sa.Column("name", sa.String(length=64), nullable=False),
            sa.Column("cidr", sa.String(length=64), nullable=False),
            sa.Column("radio_type", sa.String(length=16), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint("id", name="radio_networks_pkey"),
            sa.UniqueConstraint("name", name="radio_networks_name_key"),
            sa.UniqueConstraint("cidr", name="radio_networks_cidr_key"),
        )
    if "eud_connect_events" not in tables:
        op.create_table(
            "eud_connect_events",
            sa.Column("id", sa.Integer(), nullable=False),
            sa.Column("eud_uid", sa.String(length=255), nullable=False),
            sa.Column("at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(
                ["eud_uid"], ["euds.uid"], name="eud_connect_events_eud_uid", ondelete="CASCADE"
            ),
            sa.PrimaryKeyConstraint("id", name="eud_connect_events_pkey"),
        )
    inspector = _inspector()
    indexes = {i["name"] for i in inspector.get_indexes("eud_connect_events")}
    missing_indexes = [(n, c) for n, c in _EVENT_INDEXES if n not in indexes]
    if missing_indexes:
        with op.batch_alter_table("eud_connect_events", schema=None) as batch_op:
            for name, column in missing_indexes:
                batch_op.create_index(name, [column], unique=False)

    columns = {c["name"] for c in inspector.get_columns("euds")}
    missing_columns = [(n, t) for n, t in _EUD_COLUMNS if n not in columns]
    add_fk = not _euds_fk_exists(inspector)
    if missing_columns or add_fk:
        with op.batch_alter_table("euds", schema=None) as batch_op:
            for name, type_ in missing_columns:
                batch_op.add_column(sa.Column(name, type_(), nullable=True))
            if add_fk:
                batch_op.create_foreign_key(
                    _FK, "radio_networks", ["radio_network_id"], ["id"], ondelete="SET NULL"
                )


def downgrade():
    inspector = _inspector()
    tables = set(inspector.get_table_names())
    columns = {c["name"] for c in inspector.get_columns("euds")}
    fk_names = [
        fk["name"]
        for fk in inspector.get_foreign_keys("euds")
        if fk.get("constrained_columns") == ["radio_network_id"] and fk.get("name")
    ]
    present = [n for n, _ in reversed(_EUD_COLUMNS) if n in columns]
    if present or fk_names:
        with op.batch_alter_table("euds", schema=None) as batch_op:
            for name in fk_names:
                batch_op.drop_constraint(name, type_="foreignkey")
            for name in present:
                batch_op.drop_column(name)
    if "eud_connect_events" in tables:
        indexes = {i["name"] for i in inspector.get_indexes("eud_connect_events")}
        with op.batch_alter_table("eud_connect_events", schema=None) as batch_op:
            for name, _ in reversed(_EVENT_INDEXES):
                if name in indexes:
                    batch_op.drop_index(name)
        op.drop_table("eud_connect_events")
    if "radio_networks" in tables:
        op.drop_table("radio_networks")
