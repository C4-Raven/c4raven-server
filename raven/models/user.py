from datetime import datetime, timezone

import sqlalchemy.exc
from flask import current_app
from flask_security.models import fsqla_v3 as fsqla
from sqlalchemy import Boolean, Integer, String, Text, false, true
from sqlalchemy.orm import relationship

from raven.admin_view import parse_areas
from raven.extensions import db
from raven.models.serialization import columns, each

# FsUserMixin needs Flask-Security's tables bound before the class is defined. Callers normally
# do this first; bind here too so that importing this module early can't break it.
if fsqla.FsModels.db is None:
    try:
        fsqla.FsModels.set_db_info(db)
    except sqlalchemy.exc.InvalidRequestError:
        pass

# Mapped here so that standalone processes can configure User's relationships
from raven.models.DataPackageRecipient import DataPackageRecipient  # noqa: F401
from raven.models.Group import Group  # noqa: F401
from raven.models.SupportingDocument import SupportingDocument  # noqa: F401
from raven.models.Token import Token  # noqa: F401
from raven.models.WebAuthn import WebAuthn  # noqa: F401

_ACCOUNT = (
    "id", "username", "active", "site_access", "last_login_at", "current_login_at",
    "last_login_ip", "current_login_ip", "email", "login_count", "cert_validity_days",
)  # fmt: skip

# A federated device is not connected to this server: it counts as online while its partner
# keeps relaying it, i.e. it was heard in the last 10 minutes (the Network tab's "lost" limit,
# raven.blueprints.raven_api.radio_api.LOST_S).
FEDERATED_ONLINE_S = 600


def _eud_online(eud):
    """A local device: connected now. A federated one: heard recently and not marked offline."""
    if not eud.federated_from:
        return eud.last_status == "Connected"
    if eud.last_status == "Disconnected":
        return False
    heard = [t for t in (eud.last_rx_at, eud.last_event_time) if t is not None]
    if not heard:
        return False
    last = max(t if t.tzinfo else t.replace(tzinfo=timezone.utc) for t in heard)
    return (datetime.now(timezone.utc) - last).total_seconds() <= FEDERATED_ONLINE_S


# JSON key -> (relationship, method rendering each item)
_RELATED = {
    "euds": ("euds", "serialize"),
    "video_streams": ("video_streams", "serialize"),
    "roles": ("roles", "serialize"),
    "groups": ("groups", "serialize"),
    "group_memberships": ("group_memberships", "to_json"),
}


# The first administrator's password until its first sign-in on the web page
DEFAULT_PASSWORD = "password"


class User(db.Model, fsqla.FsUserMixin):
    """A Flask-Security user."""

    __tablename__ = "user"

    # Not required and not unique: many users have no email address
    email = db.Column(String(255), nullable=True, unique=False)
    site_access = db.Column(Boolean, nullable=False, default=True, server_default=true())
    # While set, the user may do nothing through the API but change their password
    force_password_change = db.Column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    # NULL = the server default (RAVEN_CA_EXPIRATION_TIME)
    cert_validity_days = db.Column(Integer, nullable=True)
    # JSON list of the admin areas a superadmin enabled for an admin_viewer
    admin_view_areas = db.Column(Text, nullable=True)
    # Where the account comes from: NULL = Raven's own, "tak" = a TAK Server account linked on
    # its first web login (TAK Server mode)
    source = db.Column(String(16), nullable=True)

    def is_unchanged_default(self, password) -> bool:
        """Whether this is the well-known first password, which is only good for changing it on the
        web page. Passwords an administrator hands out are too long to match, so new users can
        still enroll a device before their first visit to the web page."""
        return bool(self.force_password_change) and password == DEFAULT_PASSWORD

    video_streams = relationship("VideoStream", back_populates="user")
    euds = relationship("EUD", back_populates="user")
    data_packages = relationship("DataPackage", back_populates="user")
    certificate = relationship("Certificate", back_populates="user")
    mission_invitations = relationship("MissionInvitation", back_populates="user")
    tokens = relationship("Token", back_populates="user")
    supporting_documents = relationship("SupportingDocument", back_populates="uploaded_by")
    groups = relationship("Group", secondary="groups_users", back_populates="users", viewonly=True)
    group_memberships = relationship("GroupUser", cascade="all, delete")

    def serialize(self):
        """The account as the admin UI shows it. Never put an auth token in here."""
        account = columns(self, _ACCOUNT)
        account["admin_view_areas"] = parse_areas(self.admin_view_areas)
        # A system account other administrators can't modify
        protected = current_app.config.get("RAVEN_PROTECTED_USERNAMES") or []
        account["protected"] = self.username in protected
        for key, (collection, method) in _RELATED.items():
            account[key] = each(getattr(self, collection), method)
        account.update(self._presence())
        return account

    def _presence(self):
        """For the Users page: whether any of the account's devices is connected now, and the
        Federation Hub partner its devices came from (federated accounts only)."""
        euds = list(self.euds or [])
        federated = next((e for e in euds if e.federated_from), None)
        return {
            "online": any(_eud_online(e) for e in euds),
            "federated_from": federated.federated_from if federated else None,
            "federated_from_name": federated.federated_from_name() if federated else None,
        }

    def to_json(self):
        return self.serialize()

    # Kept from the former @dataclass (which had no fields of its own): all Users compare equal
    def __eq__(self, other):
        if other.__class__ is not self.__class__:
            return NotImplemented
        return True

    __hash__ = None
