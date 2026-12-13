from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from raven.extensions import db

# Rows older than this are pruned whenever a new one is inserted
WINDOW_SECONDS = 3600


class EUDConnectEvent(db.Model):
    """One new streaming connection of a device (EudHandler inserts it). Only the last hour is
    kept: the Network page shows reconnects in the last hour as max(count - 1, 0)."""

    __tablename__ = "eud_connect_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    eud_uid: Mapped[str] = mapped_column(
        String(255), ForeignKey("euds.uid", ondelete="CASCADE"), nullable=False, index=True
    )
    at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True, default=lambda: datetime.now(timezone.utc)
    )
