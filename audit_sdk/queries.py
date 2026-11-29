"""Read helpers used by the demo API and by the acceptance tests."""

from __future__ import annotations

import uuid

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from .models import AuditLog, AuditOutbox


def select_audit_for_org(org_id: uuid.UUID, *, limit: int = 100) -> Select[tuple[AuditLog]]:
    """Select published audit rows of one tenant, newest first."""
    return (
        select(AuditLog)
        .where(AuditLog.org_id == org_id)
        .order_by(AuditLog.occurred_at.desc())
        .limit(limit)
    )


def count_outbox(session: Session) -> int:
    """Total staging rows, published or not."""
    return int(session.scalar(select(func.count()).select_from(AuditOutbox)) or 0)


def count_outbox_pending(session: Session) -> int:
    """Staging rows that the publisher has not moved yet."""
    return int(
        session.scalar(
            select(func.count()).select_from(AuditOutbox).where(AuditOutbox.published_at.is_(None))
        )
        or 0
    )


def count_audit_log(session: Session) -> int:
    """Total published audit rows."""
    return int(session.scalar(select(func.count()).select_from(AuditLog)) or 0)
