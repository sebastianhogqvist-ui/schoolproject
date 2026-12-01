"""SQLAlchemy 2.0 ORM models.

Module-level documentation explaining the ORM model design and security rules.

This module defines the SQLAlchemy 2.0 declarative ORM models used by the
application. Each model maps to a single database table and exposes typed
columns through ``Mapped`` annotations. The models encode the security rules
of the system directly into the schema so that misuse is structurally hard.

Storage rules enforced by the schema itself:

* ``licenses.key_hash`` holds only the hex HMAC-SHA256 of a canonical key,
  computed with a server-side pepper. The plaintext license key is never
  persisted anywhere in the database, so the table can never leak a usable
  license even on a full dump.
* ``hwid_hash`` columns hold a second, server-side HMAC of the client value.
  Because the HMAC uses a server-side secret, a stolen row is not replayable
  against a client and cannot be forged offline.
* ``admins.password_hash`` holds an argon2id hash produced by argon2-cffi.
  Plaintext passwords are never stored, logged or returned.
* ``audit_logs.metadata_json`` is for non-sensitive context only. Tokens,
  passwords, peppers and raw HWIDs must never be written there. Callers are
  responsible for sanitizing metadata before persistence.

Foreign key cascades:

* LicenseActivation and SessionRecord rows reference licenses.id with
  ON DELETE CASCADE, so deleting a license removes its audit trail and
  sessions atomically.
* SecurityEvent references licenses.id with ON DELETE SET NULL, so a license
  can be removed without losing the historical security record; the event
  simply becomes orphaned and still queryable.

Index rationale:

* Hot-path lookups (key_hash, jti, action, target_id, success) are indexed.
* Composite indexes support the enforcement engine's time-windowed queries
  (license_id + created_at, license_id + revoked_at, level + created_at).
* expires_at and restricted_until are indexed to support expiry sweeps.
"""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator

from app.db import Base

# Length constants for column sizing. Each value is documented below.
HASH_LENGTH = 64
KEY_HASH_LENGTH = 64
PASSWORD_HASH_LENGTH = 255
IP_LENGTH = 45
USER_AGENT_LENGTH = 256
NOTE_LENGTH = 255
SHORT_CODE_LENGTH = 32
CODE_LENGTH = 64
USERNAME_LENGTH = 64

# Allowed activation types recorded in the audit trail.
ACTIVATION_TYPES = (
    "ACTIVATE",
    "AUTHENTICATE",
    "REAUTHENTICATE",
)
# Allowed actor types for audit log entries.
ACTOR_TYPES = (
    "ADMIN",
    "CLIENT",
    "SYSTEM",
)
# Default status assigned to a freshly created license.
DEFAULT_LICENSE_STATUS = "UNACTIVATED"

# Security event severity levels (0-3, graduated). Higher is more severe.
SECURITY_LEVEL_INFO = 0
SECURITY_LEVEL_LOW = 1
SECURITY_LEVEL_MEDIUM = 2
SECURITY_LEVEL_CRITICAL = 3
SECURITY_LEVELS = (
    SECURITY_LEVEL_INFO,
    SECURITY_LEVEL_LOW,
    SECURITY_LEVEL_MEDIUM,
    SECURITY_LEVEL_CRITICAL,
)

# Security event lifecycle states.
EVENT_STATUS_CONFIRMED = "CONFIRMED"
EVENT_STATUS_DISMISSED = "DISMISSED"
EVENT_STATUS_FALSE_POSITIVE = "FALSE_POSITIVE"
EVENT_STATUSES = (
    EVENT_STATUS_CONFIRMED,
    EVENT_STATUS_DISMISSED,
    EVENT_STATUS_FALSE_POSITIVE,
)

# Actions the enforcement engine can take when recording an event.
ACTION_WARN = "WARN"
ACTION_RESTRICT = "RESTRICT"
ACTION_BAN = "BAN"
ACTION_NONE = "NONE"
ACTIONS = (
    ACTION_NONE,
    ACTION_WARN,
    ACTION_RESTRICT,
    ACTION_BAN,
)


class UtcDateTime(TypeDecorator[datetime]):
    """A ``DateTime(timezone=True)`` that always round-trips as aware UTC.

    SQLite has no native timestamptz and hands back naive values, which would
    make ``row.expires_at <= datetime.now(UTC)`` raise TypeError. Normalizing
    on the way in and out keeps every timestamp comparable.
    """

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(
        self, value: datetime | None, dialect: Any
    ) -> datetime | None:
        """Normalize an outgoing timestamp to aware UTC."""
        # Step one: check for None.
        checked_none = self.check_none(value=value)
        if checked_none is None and value is None:
            return checked_none
        # Step two: check tzinfo.
        has_tzinfo = self.check_tzinfo(value=value)
        # Step three: attach UTC if naive.
        attached = self.attach_utc(value=value, has_tzinfo=has_tzinfo)
        # Step four: convert to UTC.
        converted = self.convert_to_utc(value=attached)
        # Step five: return aware UTC datetime.
        return self.return_utc_datetime(value=converted)

    def check_none(self, value: datetime | None) -> datetime | None:
        """Return None when the input value is None."""
        if value is None:
            return None
        return value

    def check_tzinfo(self, value: datetime | None) -> bool:
        """Determine whether the value already carries tzinfo."""
        if value is None:
            return False
        tzinfo = value.tzinfo
        if tzinfo is None:
            return False
        return True

    def attach_utc(self, value: datetime | None, has_tzinfo: bool) -> datetime | None:
        """Attach UTC tzinfo when the value is naive."""
        if value is None:
            return None
        if has_tzinfo is False:
            attached = value.replace(tzinfo=UTC)
            return attached
        return value

    def convert_to_utc(self, value: datetime | None) -> datetime | None:
        """Convert an aware datetime to UTC."""
        if value is None:
            return None
        converted = value.astimezone(UTC)
        return converted

    def return_utc_datetime(self, value: datetime | None) -> datetime | None:
        """Return the normalized aware UTC datetime."""
        if value is None:
            return None
        return value

    def process_result_value(
        self, value: datetime | None, dialect: Any
    ) -> datetime | None:
        """Re-attach UTC to a timestamp that lost its offset in storage."""
        # Step one: check for None.
        checked_none = self.check_none(value=value)
        if checked_none is None and value is None:
            return checked_none
        # Step two: check tzinfo.
        has_tzinfo = self.check_tzinfo(value=value)
        # Step three: attach UTC if naive.
        attached = self.attach_utc(value=value, has_tzinfo=has_tzinfo)
        # Step four: convert to UTC.
        converted = self.convert_to_utc(value=attached)
        # Step five: return aware UTC datetime.
        return self.return_utc_datetime(value=converted)


def utcnow() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    # Step one: call datetime.now with UTC.
    now_value = call_datetime_now()
    # Step two: attach UTC tzinfo.
    attached = attach_utc_to_now(value=now_value)
    # Step three: return the aware UTC datetime.
    return return_utc_datetime_from_now(value=attached)


def call_datetime_now() -> datetime:
    """Call datetime.now(UTC) and return the result."""
    result = datetime.now(UTC)
    return result


def attach_utc_to_now(value: datetime) -> datetime:
    """Attach UTC tzinfo to a naive now value if needed."""
    tzinfo = value.tzinfo
    if tzinfo is None:
        attached = value.replace(tzinfo=UTC)
        return attached
    converted = value.astimezone(UTC)
    return converted


def return_utc_datetime_from_now(value: datetime) -> datetime:
    """Return the final aware UTC datetime."""
    return value


class License(Base):
    """A license key. Only the HMAC of the key is stored, never the key itself."""

    __tablename__ = "licenses"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
    )
    key_hash: Mapped[str] = mapped_column(
        String(KEY_HASH_LENGTH),
        unique=True,
        index=True,
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        String(SHORT_CODE_LENGTH),
        index=True,
        nullable=False,
        default=DEFAULT_LICENSE_STATUS,
    )
    hwid_hash: Mapped[str | None] = mapped_column(
        String(HASH_LENGTH),
        nullable=True,
    )
    note: Mapped[str | None] = mapped_column(
        String(NOTE_LENGTH),
        nullable=True,
    )
    metadata_json: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        UtcDateTime,
        nullable=False,
        default=utcnow,
        server_default=func.now(),
    )
    activated_at: Mapped[datetime | None] = mapped_column(
        UtcDateTime,
        nullable=True,
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        UtcDateTime,
        nullable=True,
        index=True,
    )
    last_validated_at: Mapped[datetime | None] = mapped_column(
        UtcDateTime,
        nullable=True,
    )
    activation_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        UtcDateTime,
        nullable=True,
    )
    suspended_at: Mapped[datetime | None] = mapped_column(
        UtcDateTime,
        nullable=True,
    )
    restricted_until: Mapped[datetime | None] = mapped_column(
        UtcDateTime,
        nullable=True,
        index=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        UtcDateTime,
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
        server_default=func.now(),
    )

    activations: Mapped[list["LicenseActivation"]] = relationship(
        back_populates="license",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    sessions: Mapped[list["SessionRecord"]] = relationship(
        back_populates="license",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    def __repr__(self) -> str:
        """Render without leaking the key hash."""
        extracted_id = self.extract_id()
        extracted_status = self.extract_status()
        extracted_count = self.extract_activation_count()
        built = self.build_repr_string(
            extracted_id=extracted_id,
            extracted_status=extracted_status,
            extracted_count=extracted_count,
        )
        return self.return_repr(value=built)

    def extract_id(self) -> Any:
        """Extract the id attribute."""
        value = self.id
        return value

    def extract_status(self) -> Any:
        """Extract the status attribute."""
        value = self.status
        return value

    def extract_activation_count(self) -> Any:
        """Extract the activation_count attribute."""
        value = self.activation_count
        return value

    def build_repr_string(
        self,
        extracted_id: Any,
        extracted_status: Any,
        extracted_count: Any,
    ) -> str:
        """Build the repr string from extracted values."""
        result = (
            "<License "
            + "id="
            + str(extracted_id)
            + " status="
            + repr(extracted_status)
            + " activations="
            + str(extracted_count)
            + ">"
        )
        return result

    def return_repr(self, value: str) -> str:
        """Return the built repr string."""
        return value


class LicenseActivation(Base):
    """Append-only audit trail of every activate/authenticate attempt."""

    __tablename__ = "license_activations"
    __table_args__ = (
        Index(
            "ix_license_activations_license_id_created_at",
            "license_id",
            "created_at",
        ),
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
    )
    license_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("licenses.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    hwid_hash: Mapped[str] = mapped_column(
        String(HASH_LENGTH),
        nullable=False,
    )
    activation_type: Mapped[str] = mapped_column(
        String(SHORT_CODE_LENGTH),
        nullable=False,
    )
    ip: Mapped[str] = mapped_column(
        String(IP_LENGTH),
        nullable=False,
    )
    user_agent: Mapped[str] = mapped_column(
        String(USER_AGENT_LENGTH),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        UtcDateTime,
        nullable=False,
        default=utcnow,
        server_default=func.now(),
    )

    license: Mapped[License] = relationship(
        back_populates="activations",
    )

    def __repr__(self) -> str:
        """Render without leaking the HWID hash."""
        extracted_id = self.id
        extracted_license_id = self.license_id
        extracted_type = self.activation_type
        built = (
            "<LicenseActivation "
            + "id="
            + str(extracted_id)
            + " license_id="
            + str(extracted_license_id)
            + " type="
            + repr(extracted_type)
            + ">"
        )
        return built


class SessionRecord(Base):
    """A server-side session backing a client JWT, so it can be revoked."""

    __tablename__ = "sessions"
    __table_args__ = (
        Index(
            "ix_sessions_license_id_revoked_at",
            "license_id",
            "revoked_at",
        ),
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
    )
    jti: Mapped[str] = mapped_column(
        String(HASH_LENGTH),
        unique=True,
        index=True,
        nullable=False,
    )
    license_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("licenses.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    hwid_hash: Mapped[str] = mapped_column(
        String(HASH_LENGTH),
        nullable=False,
    )
    issued_at: Mapped[datetime] = mapped_column(
        UtcDateTime,
        nullable=False,
        default=utcnow,
        server_default=func.now(),
    )
    expires_at: Mapped[datetime] = mapped_column(
        UtcDateTime,
        nullable=False,
        index=True,
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        UtcDateTime,
        nullable=False,
        default=utcnow,
        server_default=func.now(),
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        UtcDateTime,
        nullable=True,
    )

    license: Mapped[License] = relationship(
        back_populates="sessions",
    )

    def __repr__(self) -> str:
        """Render without leaking the session id or HWID hash."""
        revoked_flag = self.revoked_at is not None
        built = (
            "<SessionRecord "
            + "id="
            + str(self.id)
            + " license_id="
            + str(self.license_id)
            + " revoked="
            + str(revoked_flag)
            + ">"
        )
        return built


class Admin(Base):
    """An administrator account. ``password_hash`` is argon2id, never plaintext."""

    __tablename__ = "admins"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
    )
    username: Mapped[str] = mapped_column(
        String(USERNAME_LENGTH),
        unique=True,
        index=True,
        nullable=False,
    )
    password_hash: Mapped[str] = mapped_column(
        String(PASSWORD_HASH_LENGTH),
        nullable=False,
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default="1",
    )
    is_superuser: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default="0",
    )
    created_at: Mapped[datetime] = mapped_column(
        UtcDateTime,
        nullable=False,
        default=utcnow,
        server_default=func.now(),
    )
    last_login_at: Mapped[datetime | None] = mapped_column(
        UtcDateTime,
        nullable=True,
    )

    def __repr__(self) -> str:
        """Render without leaking the password hash."""
        built = (
            "<Admin "
            + "id="
            + str(self.id)
            + " username="
            + repr(self.username)
            + " active="
            + str(self.is_active)
            + ">"
        )
        return built


class AuditLog(Base):
    """Structured audit trail for admin, client and system actions.

    ``metadata_json`` must hold non-sensitive context only. Never store tokens,
    passwords, peppers, plaintext keys or raw HWIDs here.
    """

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
    )
    actor_type: Mapped[str] = mapped_column(
        String(SHORT_CODE_LENGTH),
        nullable=False,
    )
    actor_id: Mapped[str | None] = mapped_column(
        String(CODE_LENGTH),
        nullable=True,
    )
    action: Mapped[str] = mapped_column(
        String(CODE_LENGTH),
        index=True,
        nullable=False,
    )
    target_type: Mapped[str] = mapped_column(
        String(SHORT_CODE_LENGTH),
        nullable=False,
    )
    target_id: Mapped[str | None] = mapped_column(
        String(CODE_LENGTH),
        index=True,
        nullable=True,
    )
    success: Mapped[bool] = mapped_column(
        Boolean,
        index=True,
        nullable=False,
    )
    ip: Mapped[str] = mapped_column(
        String(IP_LENGTH),
        nullable=False,
    )
    user_agent: Mapped[str] = mapped_column(
        String(USER_AGENT_LENGTH),
        nullable=False,
    )
    metadata_json: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        UtcDateTime,
        nullable=False,
        default=utcnow,
        server_default=func.now(),
        index=True,
    )

    def __repr__(self) -> str:
        """Render without leaking metadata contents."""
        built = (
            "<AuditLog "
            + "id="
            + str(self.id)
            + " action="
            + repr(self.action)
            + " success="
            + str(self.success)
            + ">"
        )
        return built


class SecurityEvent(Base):
    """Structured security event log for anti-tampering detection.

    Each row records one client-side integrity violation (or server-side
    suspicion).  The enforcement engine consults counts of recent events to
    decide whether a license moves up a graduated enforcement level.
    """

    __tablename__ = "security_events"
    __table_args__ = (
        Index(
            "ix_security_events_license_id_created_at",
            "license_id",
            "created_at",
        ),
        Index(
            "ix_security_events_session_id",
            "session_id",
        ),
        Index(
            "ix_security_events_level_created_at",
            "level",
            "created_at",
        ),
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
    )
    event_id: Mapped[str] = mapped_column(
        String(36),
        unique=True,
        index=True,
        nullable=False,
    )
    license_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("licenses.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    session_id: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )
    level: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )
    category: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
    )
    rule: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )
    reason: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )
    ip: Mapped[str] = mapped_column(
        String(IP_LENGTH),
        nullable=False,
    )
    user_agent: Mapped[str] = mapped_column(
        String(USER_AGENT_LENGTH),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=EVENT_STATUS_CONFIRMED,
    )
    action_taken: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
    )
    evidence: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        UtcDateTime,
        nullable=False,
        default=utcnow,
        server_default=func.now(),
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        UtcDateTime,
        nullable=True,
    )
    resolved_by: Mapped[str | None] = mapped_column(
        String(USERNAME_LENGTH),
        nullable=True,
    )

    license_ref: Mapped["License"] = relationship(
        "License",
        foreign_keys=[license_id],
        lazy="selectin",
    )

    def __repr__(self) -> str:
        """Render a short, non-leaking identifier."""
        extracted_id = self.id
        extracted_license_id = self.license_id
        extracted_level = self.level
        extracted_category = self.category
        extracted_rule = self.rule
        built = (
            "<SecurityEvent "
            + "id="
            + str(extracted_id)
            + " license_id="
            + str(extracted_license_id)
            + " level="
            + str(extracted_level)
            + " category="
            + repr(extracted_category)
            + " rule="
            + repr(extracted_rule)
            + ">"
        )
        return built


__all__: list[str] = [
    "ACTIONS",
    "ACTION_BAN",
    "ACTION_NONE",
    "ACTION_RESTRICT",
    "ACTION_WARN",
    "ACTIVATION_TYPES",
    "ACTOR_TYPES",
    "EVENT_STATUSES",
    "EVENT_STATUS_CONFIRMED",
    "EVENT_STATUS_DISMISSED",
    "EVENT_STATUS_FALSE_POSITIVE",
    "SECURITY_LEVELS",
    "SECURITY_LEVEL_CRITICAL",
    "SECURITY_LEVEL_INFO",
    "SECURITY_LEVEL_LOW",
    "SECURITY_LEVEL_MEDIUM",
    "Admin",
    "AuditLog",
    "Base",
    "License",
    "LicenseActivation",
    "SecurityEvent",
    "SessionRecord",
    "UtcDateTime",
    "utcnow",
]
