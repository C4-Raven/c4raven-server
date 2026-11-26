"""user.source: where an account comes from

NULL for Raven's own accounts; "tak" for a TAK Server account linked on its first web login in
TAK Server mode (docs/tak-server-mode.md, "Web login").

Revision ID: b7d3e5a1c2f4
Revises: 4e932cbe1fb6
Create Date: 2026-11-26 00:00:00.000000

"""

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision = "b7d3e5a1c2f4"
down_revision = "4e932cbe1fb6"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("user", schema=None) as batch_op:
        batch_op.add_column(sa.Column("source", sa.String(length=16), nullable=True))


def downgrade():
    with op.batch_alter_table("user", schema=None) as batch_op:
        batch_op.drop_column("source")
