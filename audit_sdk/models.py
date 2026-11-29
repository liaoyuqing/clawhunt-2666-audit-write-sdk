"""SQLAlchemy 2 models for the outbox and the final audit table.

The column types are chosen so the same models run on PostgreSQL 16 in
production and on SQLite for the offline self-test: a JSON column renders as
JSONB on PostgreSQL and as TEXT elsewhere, and the UUID column degrades to a
32-character string. Nothing in the schema needs a PostgreSQL-only type, which
keeps the acceptance suite runnable without a database server.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import JSON, TypeDecorator

from .fields import dumps as dump_summary


def utcnow() -> datetime:
    """Timezone-aware UTC now, matching the ``timestamptz`` columns below."""
    return datetime.now(tz=UTC)


class JSONDocument(TypeDecorator[dict[str, Any]]):
    """Store a JSON document with a deterministic serialisation.

    PostgreSQL gets a real JSONB column; every other dialect (SQLite in the
    offline self-test) gets TEXT holding the same canonical JSON, so a byte
    comparison behaves identically on both.
    """

    impl = JSON
    cache_ok = True

    def load_dialect_impl(self, dialect):  # type: ignore[no-untyped-def]
        if dialect.name == "postgresql":
            from sqlalchemy.dialects.postgresql import JSONB

            return dialect.type_descriptor(JSONB())  # type: ignore[no-untyped-call]
        return dialect.type_descriptor(Text())

    def process_bind_param(self, value: Any, dialect):  # type: ignore[no-untyped-def]
        """Always bind the same canonical text, whichever dialect is in use."""
        return None if value is None else dump_summary(value)

    def process_result_value(self, value: Any, dialect):  # type: ignore[no-untyped-def]
        """Return a plain dict even when the driver already decoded the JSON."""
        if value is None:
            return None
        if isinstance(value, str):
            import json

            decoded: dict[str, Any] = json.loads(value)
            return decoded
        return dict(value)


class GUID(TypeDecorator[uuid.UUID]):
    """UUID column that is native on PostgreSQL and textual elsewhere."""

    impl = String(32)
    cache_ok = True

    def load_dialect_impl(self, dialect):  # type: ignore[no-untyped-def]
        if dialect.name == "postgresql":
            from sqlalchemy.dialects.postgresql import UUID as PGUUID

            return dialect.type_descriptor(PGUUID(as_uuid=True))
        return dialect.type_descriptor(String(32))

    def process_bind_param(self, value: Any, dialect):  # type: ignore[no-untyped-def]
        if value is None:
            return None
        as_uuid = value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
        return as_uuid if dialect.name == "postgresql" else as_uuid.hex

    def process_result_value(self, value: Any, dialect):  # type: ignore[no-untyped-def]
        if value is None:
            return None
        return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))


class Base(DeclarativeBase):
    """Declarative base shared by every table this SDK owns."""


class OrgScoped:
    """Columns the platform requires on every business table."""

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID | None] = mapped_column(GUID(), nullable=True)
    site_id: Mapped[uuid.UUID | None] = mapped_column(GUID(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    created_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditOutbox(OrgScoped, Base):
    """Staging row written inside the business transaction.

    The row only becomes durable evidence after the business transaction
    commits, which is what makes criterion 1 hold: a rollback takes the row
    with it because it was never a separate write.
    """

    __tablename__ = "audit_outbox"

    action: Mapped[str] = mapped_column(String(64), nullable=False)
    object_type: Mapped[str] = mapped_column(String(64), nullable=False)
    object_id: Mapped[str] = mapped_column(String(128), nullable=False)
    summary_text: Mapped[str] = mapped_column(Text, nullable=False)
    diff: Mapped[dict[str, Any]] = mapped_column(JSONDocument(), nullable=False)
    actor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    client_ip_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    client_ip_algorithm: Mapped[str] = mapped_column(
        String(32), nullable=False, default="sha256+salt:v1"
    )
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    __table_args__ = (Index("ix_audit_outbox_pending", "occurred_at", "published_at"),)


class AuditLog(OrgScoped, Base):
    """Append-only audit record produced by the publisher."""

    __tablename__ = "audit_log"

    action: Mapped[str] = mapped_column(String(64), nullable=False)
    object_type: Mapped[str] = mapped_column(String(64), nullable=False)
    object_id: Mapped[str] = mapped_column(String(128), nullable=False)
    summary_text: Mapped[str] = mapped_column(Text, nullable=False)
    diff: Mapped[dict[str, Any]] = mapped_column(JSONDocument(), nullable=False)
    actor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    client_ip_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    client_ip_algorithm: Mapped[str] = mapped_column(
        String(32), nullable=False, default="sha256+salt:v1"
    )
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    source_outbox_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("audit_outbox.id", ondelete="SET NULL"), nullable=True
    )

    __table_args__ = (
        Index("ix_audit_log_org_occurred", "org_id", "occurred_at"),
        Index("ix_audit_log_object", "object_type", "object_id"),
        UniqueConstraint("source_outbox_id", name="uq_audit_log_source_outbox"),
    )
