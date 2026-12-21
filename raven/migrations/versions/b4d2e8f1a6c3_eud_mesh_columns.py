"""euds.mesh_rx_at and euds.mesh_radio_id: an ATAK phone heard over Meshtastic

Written only by MeshtasticController.note_phone_on_mesh (the Raven Mesh plugin sends the phone's
PLI and chat through its own radio). Kept apart from last_rx_at (offline chat reads it as proof
the phone's own connection was live) and meshtastic_id (every TAK connection gets a random one).

Safe to run over a database that already has the columns.

Meshtastic was removed in 2.5.29: nothing reads or writes these columns any more. The
migration stays because databases are already at this revision.

Revision ID: b4d2e8f1a6c3
Revises: e7c1a9d35b42
Create Date: 2026-12-20 00:00:00.000000

"""

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = "b4d2e8f1a6c3"
down_revision = "e7c1a9d35b42"
branch_labels = None
depends_on = None

_COLUMNS = (
    ("mesh_rx_at", sa.DateTime),
    ("mesh_radio_id", sa.BigInteger),
)


def _columns():
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns("euds")}


def upgrade():
    missing = [(name, kind) for name, kind in _COLUMNS if name not in _columns()]
    if missing:
        with op.batch_alter_table("euds", schema=None) as batch_op:
            for name, kind in missing:
                batch_op.add_column(sa.Column(name, kind(), nullable=True))


def downgrade():
    present = [name for name, _ in reversed(_COLUMNS) if name in _columns()]
    if present:
        with op.batch_alter_table("euds", schema=None) as batch_op:
            for name in present:
                batch_op.drop_column(name)
