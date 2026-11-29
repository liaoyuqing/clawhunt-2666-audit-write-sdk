"""The public write path: :func:`record`, its bulk form, and their helpers."""

from __future__ import annotations

import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .config import resolve_ip_salt
from .context import current_context, current_session
from .digest import DIGEST_ALGORITHM, ip_digest
from .errors import AuditContextError
from .fields import DEFAULT_POLICY, FieldPolicy
from .models import AuditOutbox, utcnow

MAX_SUMMARY_CHARS = 500
MAX_IDENTIFIER_CHARS = 128
#: Rows are staged in chunks so one huge bulk call cannot exhaust the session.
BULK_CHUNK_SIZE = 500

#: Control characters would let a caller smuggle newlines or terminal escapes
#: into the audit text, where they could break log lines or a future viewer.
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def _require_text(value: str, name: str, limit: int) -> str:
    """Validate, flatten and truncate one stored text field.

    The stored text is a single line of plain text: control characters are
    removed and runs of whitespace are collapsed before the length limit is
    applied, so the value always fits the column and can never carry a
    newline or an escape sequence into a log viewer.
    """
    if not isinstance(value, str) or not value.strip():
        raise AuditContextError(f"{name} must be a non-empty string")
    cleaned = _CONTROL_RE.sub(" ", value)
    cleaned = " ".join(cleaned.split())
    if not cleaned:
        raise AuditContextError(f"{name} must contain at least one printable character")
    if len(cleaned) > limit:
        return cleaned[:limit]
    return cleaned


@dataclass(frozen=True, slots=True)
class AuditEntry:
    """One row of a bulk call: the same arguments :func:`record` takes."""

    action: str
    object_type: str
    object_id: str
    summary: str
    before: Mapping[str, Any] | None = None
    after: Mapping[str, Any] | None = None


def _build_row(
    *,
    ctx: Any,
    action: str,
    object_type: str,
    object_id: str,
    summary: str,
    before: Mapping[str, Any] | None,
    after: Mapping[str, Any] | None,
    policy: FieldPolicy,
    digest: str | None,
) -> AuditOutbox:
    diff = policy.summarize(before, after)
    policy.assert_clean(diff, before=before, after=after)
    stamp = utcnow()
    return AuditOutbox(
        id=uuid.uuid4(),
        org_id=ctx.org_id,
        site_id=ctx.site_id,
        created_by=ctx.actor,
        updated_at=stamp,
        action=_require_text(action, "action", 64),
        object_type=_require_text(object_type, "object_type", 64),
        object_id=_require_text(object_id, "object_id", MAX_IDENTIFIER_CHARS),
        summary_text=_require_text(summary, "summary", MAX_SUMMARY_CHARS),
        diff=diff,
        actor=ctx.actor,
        request_id=ctx.request_id,
        client_ip_digest=digest,
        client_ip_algorithm=DIGEST_ALGORITHM,
        occurred_at=stamp,
        attempts=0,
    )


def _prepare() -> tuple[Any, Any, str | None]:
    """Return the bound context, the business session and the address digest."""
    ctx = current_context()
    if ctx is None:
        raise AuditContextError(
            "no audit context is bound; wrap the unit of work in audit.bound_context(...)"
        )
    target = current_session()
    if target is None:
        raise AuditContextError(
            "record() needs the business session; pass session= or use audit.session_scope(...)"
        )
    return ctx, target, ip_digest(ctx.client_ip, resolve_ip_salt())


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
    digest = ip_digest(ctx.client_ip, resolve_ip_salt())
    row = _build_row(
        ctx=ctx,
        action=action,
        object_type=object_type,
        object_id=object_id,
        summary=summary,
        before=before,
        after=after,
        policy=policy,
        digest=digest,
    )
    target.add(row)
    return row


def record_many(
    entries: Sequence[AuditEntry | Mapping[str, Any]],
    *,
    policy: FieldPolicy = DEFAULT_POLICY,
    session: Any | None = None,
) -> list[AuditOutbox]:
    """Stage many audit rows in the caller's transaction, one add_all per chunk.

    This is the bulk form of :func:`record`: a list of distinct changes (for
    example the rows a single import touched) is staged with one call, still
    inside the business transaction, so a rollback discards all of them. Every
    row keeps its own before/after summary.

    An empty sequence raises instead of silently writing nothing: a bulk call
    that produces no audit row is almost always a caller bug, and swallowing it
    would hide the very gap this SDK exists to close.
    """
    ctx, target, digest = _prepare()
    target = session if session is not None else target
    rows_input = [_as_entry(item) for item in entries]
    if not rows_input:
        raise AuditContextError("record_many() needs at least one entry")

    staged: list[AuditOutbox] = []
    for start in range(0, len(rows_input), BULK_CHUNK_SIZE):
        chunk = rows_input[start : start + BULK_CHUNK_SIZE]
        batch = [
            _build_row(
                ctx=ctx,
                action=item.action,
                object_type=item.object_type,
                object_id=item.object_id,
                summary=item.summary,
                before=item.before,
                after=item.after,
                policy=policy,
                digest=digest,
            )
            for item in chunk
        ]
        target.add_all(batch)
        staged.extend(batch)
    return staged


def record_bulk(
    action: str,
    object_type: str,
    object_ids: Sequence[str],
    summary: str,
    before: Mapping[str, Any] | None = None,
    after: Mapping[str, Any] | None = None,
    *,
    policy: FieldPolicy = DEFAULT_POLICY,
    session: Any | None = None,
) -> list[AuditOutbox]:
    """Stage one row per object id for a single bulk operation.

    This is the shape most batch endpoints need: a bulk deactivate, approve or
    export covers many objects with one actor, one reason and one transaction.
    Every affected object still gets its own audit row, so the trail stays
    per-object queryable, while the caller writes one call.

    Ids are de-duplicated and order is preserved; a blank id is rejected rather
    than silently skipped.
    """
    seen: list[str] = []
    for raw in object_ids:
        if not isinstance(raw, str) or not raw.strip():
            raise AuditContextError("every object id in a bulk call must be a non-empty string")
        text = raw.strip()
        if text not in seen:
            seen.append(text)
    entries = [
        AuditEntry(action, object_type, object_id, summary, before, after)
        for object_id in seen
    ]
    return record_many(entries, policy=policy, session=session)


def _as_entry(item: AuditEntry | Mapping[str, Any]) -> AuditEntry:
    """Accept either the dataclass or a plain mapping with the same keys."""
    if isinstance(item, AuditEntry):
        return item
    try:
        return AuditEntry(
            action=item["action"],
            object_type=item["object_type"],
            object_id=item["object_id"],
            summary=item["summary"],
            before=item.get("before"),
            after=item.get("after"),
        )
    except KeyError as exc:
        raise AuditContextError(f"an audit entry is missing the field {exc.args[0]!r}") from exc
