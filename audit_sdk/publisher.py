"""Outbox publisher: moves committed staging rows into the audit table."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import AuditLog, AuditOutbox, utcnow

DEFAULT_BATCH_SIZE = 200


@dataclass(frozen=True, slots=True)
class PublishResult:
    """Outcome of one publisher pass, used by tests and by the CLI."""

    published: int
    already_present: int
    scanned: int

    def as_dict(self) -> dict[str, int]:
        return {
            "published": self.published,
            "already_present": self.already_present,
            "scanned": self.scanned,
        }


def _to_log(row: AuditOutbox) -> AuditLog:
    return AuditLog(
        id=uuid.uuid4(),
        org_id=row.org_id,
        site_id=row.site_id,
        created_by=row.created_by,
        updated_at=utcnow(),
        action=row.action,
        object_type=row.object_type,
        object_id=row.object_id,
        summary_text=row.summary_text,
        diff=row.diff,
        actor=row.actor,
        request_id=row.request_id,
        client_ip_digest=row.client_ip_digest,
        client_ip_algorithm=row.client_ip_algorithm,
        occurred_at=row.occurred_at,
        source_outbox_id=row.id,
    )


def publish_pending(session: Session, *, batch_size: int = DEFAULT_BATCH_SIZE) -> PublishResult:
    """Copy unpublished outbox rows into ``audit_log`` and mark them done.

    Runs in its own transaction, strictly after the business transaction
    committed: nothing here can resurrect a row that was rolled back.

    Idempotency has two layers. Rows already present in ``audit_log`` are
    filtered out before insertion, and the unique constraint on
    ``audit_log.source_outbox_id`` stops a concurrent worker that raced past
    the filter. On PostgreSQL the read takes ``FOR UPDATE SKIP LOCKED`` so
    several publishers can run at once without blocking each other; on the
    SQLite used by the offline self-test that clause is skipped, because the
    file database serialises writers anyway.
    """
    statement = (
        select(AuditOutbox)
        .where(AuditOutbox.published_at.is_(None))
        .order_by(AuditOutbox.occurred_at)
        .limit(batch_size)
    )
    if session.bind is not None and session.bind.dialect.name == "postgresql":
        statement = statement.with_for_update(skip_locked=True)
    rows = list(session.scalars(statement))
    if not rows:
        session.commit()
        return PublishResult(published=0, already_present=0, scanned=0)

    candidate_ids = [row.id for row in rows]
    existing = set(
        session.scalars(
            select(AuditLog.source_outbox_id).where(
                AuditLog.source_outbox_id.in_(candidate_ids)
            )
        )
    )

    published = 0
    already_present = 0
    finished_at = utcnow()
    for row in rows:
        if row.id in existing:
            row.published_at = finished_at
            already_present += 1
            continue
        session.add(_to_log(row))
        row.published_at = finished_at
        row.attempts = (row.attempts or 0) + 1
        published += 1
    session.commit()
    return PublishResult(published=published, already_present=already_present, scanned=len(rows))
