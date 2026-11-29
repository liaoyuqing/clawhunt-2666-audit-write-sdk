"""The public write path: :func:`record` and its helpers."""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from typing import Any

from .config import resolve_ip_salt
from .context import current_context, current_session
from .digest import DIGEST_ALGORITHM, ip_digest
from .errors import AuditContextError
from .fields import DEFAULT_POLICY, FieldPolicy
from .models import AuditOutbox, utcnow

MAX_SUMMARY_CHARS = 500
MAX_IDENTIFIER_CHARS = 128


def _require_text(value: str, name: str, limit: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AuditContextError(f"{name} must be a non-empty string")
    trimmed = value.strip()
    if len(trimmed) > limit:
        return trimmed[:limit]
    return trimmed


def record(
    action: str,
    object_type: str,
    object_id: str,
    summary: str,
    before: Mapping[str, Any] | None = None,
    after: Mapping[str, Any] | None = None,
    *,
    policy: FieldPolicy = DEFAULT_POLICY,
    session: Any | None = None,
) -> AuditOutbox:
    """Stage one audit row inside the caller's transaction.

    The row is added to the session the caller already opened; this function
    never commits, never flushes and never opens a connection of its own. That
    is the whole mechanism behind criterion 1: if the business code raises and
    the unit of work rolls back, the staged row disappears with it.

    Returns the pending ORM object so tests and callers can inspect the row
    before it is flushed; callers must not commit it themselves.
    """
    ctx = current_context()
    if ctx is None:
        raise AuditContextError(
            "no audit context is bound; wrap the unit of work in audit.bound_context(...)"
        )
    target = session if session is not None else current_session()
    if target is None:
        raise AuditContextError(
            "record() needs the business session; pass session= or use audit.session_scope(...)"
        )

    diff = policy.summarize(before, after)
    policy.assert_clean(diff, before=before, after=after)

    salt = resolve_ip_salt()
    digest = ip_digest(ctx.client_ip, salt)

    row = AuditOutbox(
        id=uuid.uuid4(),
        org_id=ctx.org_id,
        site_id=ctx.site_id,
        created_by=ctx.actor,
        updated_at=utcnow(),
        action=_require_text(action, "action", 64),
        object_type=_require_text(object_type, "object_type", 64),
        object_id=_require_text(object_id, "object_id", MAX_IDENTIFIER_CHARS),
        summary_text=_require_text(summary, "summary", MAX_SUMMARY_CHARS),
        diff=diff,
        actor=ctx.actor,
        request_id=ctx.request_id,
        client_ip_digest=digest,
        client_ip_algorithm=DIGEST_ALGORITHM,
        occurred_at=utcnow(),
        attempts=0,
    )
    target.add(row)
    return row

