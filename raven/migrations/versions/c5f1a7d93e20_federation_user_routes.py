"""federation_user_routes: local users routed to Federation Hub partners

One row per (user, partner) an admin routed on the Federation Hub page's "Users routing" tab
(raven/fedhub_routing.py).

Revision ID: c5f1a7d93e20
Revises: b7d3e5a1c2f4
Create Date: 2026-12-09 00:00:00.000000

"""

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision = "c5f1a7d93e20"
down_revision = "b7d3e5a1c2f4"
branch_labels = None
depends_on = None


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


def downgrade():
    with op.batch_alter_table("federation_user_routes", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_federation_user_routes_user_id"))
        batch_op.drop_index(batch_op.f("ix_federation_user_routes_partner_id"))
    op.drop_table("federation_user_routes")
