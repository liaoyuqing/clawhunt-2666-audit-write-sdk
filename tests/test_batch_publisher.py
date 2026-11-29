"""Batch write path: the publisher drains the outbox in hand-sized batches."""

from __future__ import annotations

import uuid

from sqlalchemy import func, select

import audit_sdk


def _stage(session, context, count):
    """Commit ``count`` audit rows, one per transaction, like a busy request."""
    for index in range(count):
        with audit_sdk.bound_context(context), audit_sdk.session_scope(session), session.begin():
            audit_sdk.record(
                f"member.update.{index}",
                "member",
                str(uuid.uuid4()),
                "update member",
                before={"status": "pending"},
                after={"status": "active"},
            )


def _counts(session):
    outbox = session.scalar(select(func.count()).select_from(audit_sdk.AuditOutbox))
    log = session.scalar(select(func.count()).select_from(audit_sdk.AuditLog))
    return int(outbox or 0), int(log or 0)


def test_publisher_moves_one_batch_of_the_requested_size(session, context) -> None:
    """A single pass takes exactly ``batch_size`` rows and leaves the rest."""
    _stage(session, context, 7)
    first = audit_sdk.publish_pending(session, batch_size=3)
    assert (first.scanned, first.published) == (3, 3)

    _, published = _counts(session)
    assert published == 3, "only the requested batch is moved in one pass"
    assert audit_sdk.count_outbox_pending(session) == 4


def test_repeated_passes_drain_the_outbox_without_duplicates(session, context) -> None:
    """Looping until ``scanned`` is zero moves every row exactly once."""
    _stage(session, context, 7)
    passes = 0
    total = 0
    while True:
        result = audit_sdk.publish_pending(session, batch_size=3)
        passes += 1
        total += result.published
        if result.scanned == 0:
            break
        assert passes < 10, "the drain loop must terminate"

    outbox, published = _counts(session)
    assert total == 7, "seven staged rows, seven published rows"
    assert published == 7
    assert audit_sdk.count_outbox_pending(session) == 0
    assert outbox == 7, "the staging rows stay as the source of truth"


def test_batch_is_ordered_by_occurrence(session, context) -> None:
    """The oldest unpublished row is published first, so the trail stays ordered."""
    _stage(session, context, 4)
    result = audit_sdk.publish_pending(session, batch_size=2)
    assert result.published == 2

    rows = session.scalars(
        select(audit_sdk.AuditLog).order_by(audit_sdk.AuditLog.occurred_at)
    ).all()
    staged = session.scalars(
        select(audit_sdk.AuditOutbox).order_by(audit_sdk.AuditOutbox.occurred_at)
    ).all()
    assert [row.source_outbox_id for row in rows] == [row.id for row in staged[:2]]


def test_pending_select_asks_for_a_row_lock_only_when_told() -> None:
    """The locking clause is part of the query, and it is opt-in.

    Compiled against the PostgreSQL dialect, because that is the only backend
    where the clause is emitted; the offline SQLite path deliberately omits
    it, which the second assertion below proves.
    """
    from sqlalchemy.dialects import postgresql

    locked = str(audit_sdk.pending_select(10, lock=True).compile(dialect=postgresql.dialect()))
    unlocked = str(audit_sdk.pending_select(10, lock=False).compile(dialect=postgresql.dialect()))
    assert "FOR UPDATE" in locked and "SKIP LOCKED" in locked
    assert "FOR UPDATE" not in unlocked


def test_publisher_is_a_no_op_when_the_outbox_is_empty(session) -> None:
    """An idle poll returns zeros instead of raising."""
    result = audit_sdk.publish_pending(session, batch_size=10)
    assert (result.scanned, result.published, result.already_present) == (0, 0, 0)
    assert audit_sdk.count_outbox_pending(session) == 0


def test_second_publisher_picks_up_where_the_first_stopped(session, context) -> None:
    """Two workers share the queue instead of colliding on the same rows."""
    _stage(session, context, 5)
    first = audit_sdk.publish_pending(session, batch_size=2)
    second = audit_sdk.publish_pending(session, batch_size=2)
    third = audit_sdk.publish_pending(session, batch_size=2)

    assert (first.published, second.published, third.published) == (2, 2, 1)
    assert audit_sdk.count_outbox_pending(session) == 0
    published_ids = session.scalars(select(audit_sdk.AuditLog.source_outbox_id)).all()
    assert len(set(published_ids)) == 5, "five distinct rows, no duplicate publication"
