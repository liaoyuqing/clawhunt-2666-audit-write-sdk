"""Bulk writes: many audit rows staged by one call, inside one transaction."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import func, select

import audit_sdk


def _count(session) -> int:
    return int(session.scalar(select(func.count()).select_from(audit_sdk.AuditOutbox)) or 0)


def test_bulk_call_stages_one_row_per_object(session, context) -> None:
    """AC1 still holds: the same session, the same transaction, just more rows."""
    ids = [str(uuid.uuid4()) for _ in range(5)]
    with audit_sdk.bound_context(context), audit_sdk.session_scope(session), session.begin():
        rows = audit_sdk.record_bulk(
            "member.bulk_deactivate",
            "member",
            ids,
            "bulk deactivate selected members",
            before={"status": "active"},
            after={"status": "inactive"},
        )
    assert len(rows) == 5
    assert _count(session) == 5, "one audit row per affected object, not one per call"
    assert {row.object_id for row in rows} == set(ids)


def test_bulk_rollback_discards_every_row(session, context) -> None:
    """AC1 for the bulk path: one raise drops all of the staged rows."""
    ids = [str(uuid.uuid4()) for _ in range(6)]
    with pytest.raises(RuntimeError, match="bulk step failed"):
        with audit_sdk.bound_context(context), audit_sdk.session_scope(session), session.begin():
            audit_sdk.record_bulk(
                "member.bulk_deactivate",
                "member",
                ids,
                "bulk deactivate selected members",
            )
            raise RuntimeError("bulk step failed")
    assert _count(session) == 0, "a rolled-back bulk call leaves nothing behind"


def test_bulk_deduplicates_ids_but_keeps_them_distinct(session, context) -> None:
    """A caller repeating an id must not create two rows for the same object."""
    keep = str(uuid.uuid4())
    other = str(uuid.uuid4())
    with audit_sdk.bound_context(context), audit_sdk.session_scope(session), session.begin():
        rows = audit_sdk.record_bulk(
            "member.bulk_export",
            "member",
            [keep, other, keep, f"  {other}  "],
            "bulk export",
        )
    assert [row.object_id for row in rows] == [keep, other]
    assert _count(session) == 2


def test_bulk_accepts_entries_with_their_own_summaries(session, context) -> None:
    """The list form carries a distinct before/after pair per row."""
    first, second = str(uuid.uuid4()), str(uuid.uuid4())
    entries = [
        audit_sdk.AuditEntry(
            "member.activate", "member", first, "activate one",
            before={"status": "pending"}, after={"status": "active", "phone": "13800000000"},
        ),
        {
            "action": "member.activate",
            "object_type": "member",
            "object_id": second,
            "summary": "activate two",
            "before": {"status": "pending"},
            "after": {"status": "active", "amount_cents": 130000},
        },
    ]
    with audit_sdk.bound_context(context), audit_sdk.session_scope(session), session.begin():
        rows = audit_sdk.record_many(entries)
    assert len(rows) == 2
    summaries = {row.object_id: row.diff for row in rows}
    assert summaries[first]["changed_fields"] == ["phone", "status"]
    assert summaries[second]["changed_fields"] == ["amount_cents", "status"]
    assert "13800000000" not in str(summaries[first])
    assert "130000" not in str(summaries[second])


def test_bulk_is_chunked_inside_the_same_transaction(session, context) -> None:
    """A large bulk call is staged in chunks but still rolls back as one unit."""
    ids = [str(uuid.uuid4()) for _ in range(audit_sdk.BULK_CHUNK_SIZE * 2 + 3)]
    with audit_sdk.bound_context(context), audit_sdk.session_scope(session), session.begin():
        rows = audit_sdk.record_bulk("member.bulk_export", "member", ids, "bulk export")
    assert len(rows) == len(ids)
    assert _count(session) == len(ids)
    assert len(set(ids)) == len(ids)


def test_bulk_rejects_an_empty_call(session, context) -> None:
    """A bulk call that would audit nothing is a caller bug, not a no-op."""
    with audit_sdk.bound_context(context), audit_sdk.session_scope(session):
        with pytest.raises(audit_sdk.AuditContextError, match="at least one entry"):
            audit_sdk.record_many([])
        with pytest.raises(audit_sdk.AuditContextError, match="non-empty string"):
            audit_sdk.record_bulk("member.bulk_export", "member", ["", "  "], "bulk export")
    assert _count(session) == 0
