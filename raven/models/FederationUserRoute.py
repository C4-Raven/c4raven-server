from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from raven.extensions import db


class FederationUserRoute(db.Model):
    """A local user routed to one Federation Hub partner (the Federation Hub page's "Users
    routing" tab, raven/fedhub_routing.py).

    ``partner_id`` is the id /api/fedhub/partners gives the partner (its CA uid, or the name of
    an outgoing node with no CA). It isn't a foreign key: partners live in the hub's policy, so a
    row can outlive its partner when the policy is changed outside Raven (an "orphan")."""

    __tablename__ = "federation_user_routes"
    __table_args__ = (UniqueConstraint("user_id", "partner_id", name="uq_federation_user_route"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("user.id", ondelete="CASCADE"), nullable=False, index=True
    )
    partner_id: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
