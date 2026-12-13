from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from raven.extensions import db

RADIO_TYPES = ("mpu5", "silvus", "trellisware", "harris", "other")


def _now():
    return datetime.now(timezone.utc)


class RadioNetwork(db.Model):
    """An address range an IP radio network (MPU5, Silvus, TrellisWare, Harris...) hands out.
    Devices connecting from it are grouped under it on the Network page; the narrowest
    range containing a device's address wins (raven.radio_link.match_network).

    ``cidr`` is the normalised network text ("10.20.0.0/16", "10.20.1.5/32", "fd00::/64"); a
    single address is stored as /32 or /128. Names are unique case-insensitively (checked by
    the API, raven/blueprints/raven_api/radio_api.py)."""

    __tablename__ = "radio_networks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    cidr: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    radio_type: Mapped[str | None] = mapped_column(String(16), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_now, onupdate=_now
    )
