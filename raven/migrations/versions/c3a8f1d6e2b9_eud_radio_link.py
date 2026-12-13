"""euds.connection_transport, radio_network, relayed_by: how a device reaches the server

Shown on the EUDs page as "Via radio" (raven/radio_link.py). NULL for existing rows until the
device next connects.

Safe to run over a database that already has some of these columns (a test box that ran the
unreleased build, or a partly applied offline install): existing columns are left alone.

Revision ID: c3a8f1d6e2b9
Revises: c5f1a7d93e20
Create Date: 2026-12-10 00:00:00.000000

"""

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision = "c3a8f1d6e2b9"
down_revision = "c5f1a7d93e20"
branch_labels = None
depends_on = None

_COLUMNS = ("connection_transport", "radio_network", "relayed_by")


def _euds_columns():
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns("euds")}


def upgrade():
    missing = [name for name in _COLUMNS if name not in _euds_columns()]
    if not missing:
        return
    with op.batch_alter_table("euds", schema=None) as batch_op:
        for name in missing:
            batch_op.add_column(sa.Column(name, sa.String(length=255), nullable=True))


def downgrade():
    present = [name for name in reversed(_COLUMNS) if name in _euds_columns()]
    if not present:
        return
    with op.batch_alter_table("euds", schema=None) as batch_op:
        for name in present:
            batch_op.drop_column(name)
