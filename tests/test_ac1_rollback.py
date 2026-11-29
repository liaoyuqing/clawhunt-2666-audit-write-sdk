"""AC1: a rolled-back business transaction leaves no audit record behind."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

import audit_sdk
from examples.models import Member


def _seed(session: Session, org_id: uuid.UUID) -> Member:
    member = Member(
        id=uuid.uuid4(),
        org_id=org_id,
        name="Demo Member A",
        status="pending",
        stage="lead",
    )
    session.add(member)
    session.commit()
    return member


def _counts(session: Session) -> tuple[int, int]:
    outbox = session.scalar(select(func.count()).select_from(audit_sdk.AuditOutbox))
    log = session.scalar(select(func.count()).select_from(audit_sdk.AuditLog))
    return int(outbox or 0), int(log or 0)


def test_commit_stages_exactly_one_outbox_row(session, context, org_id) -> None:
    """The happy path proves the counter can move, so the zero below means something."""
    member = _seed(session, org_id)
    with audit_sdk.bound_context(context), audit_sdk.session_scope(session), session.begin():
        member.status = "active"
        audit_sdk.record(
            "member.activate",
            "member",
            str(member.id),
            "activate member",
            before={"status": "pending"},
            after={"status": "active"},
        )
    outbox, log = _counts(session)
    assert outbox == 1, "the committed transaction must leave exactly one staging row"
    assert log == 0, "nothing is published until the publisher runs"


def test_business_rollback_leaves_zero_audit_rows(session, context, org_id) -> None:
    """AC1: raise after the audit row was staged, then check both tables."""
    member = _seed(session, org_id)
    with pytest.raises(RuntimeError, match="business step failed"):
        with audit_sdk.bound_context(context), audit_sdk.session_scope(session), session.begin():
            member.status = "active"
            audit_sdk.record(
                "member.activate",
                "member",
                str(member.id),
                "activate member",
                before={"status": "pending"},
                after={"status": "active"},
            )
            raise RuntimeError("business step failed")

    outbox, log = _counts(session)
    assert (outbox, log) == (0, 0), f"expected no audit rows after rollback, got {outbox}/{log}"


def test_rollback_keeps_previously_committed_rows(session, context, org_id) -> None:
    """AC1 boundary: the guarantee is per transaction, not a global wipe."""
    member = _seed(session, org_id)
    with audit_sdk.bound_context(context), audit_sdk.session_scope(session), session.begin():
        audit_sdk.record("member.note", "member", str(member.id), "first change")

    with pytest.raises(RuntimeError):
        with audit_sdk.bound_context(context), audit_sdk.session_scope(session), session.begin():
            audit_sdk.record("member.note", "member", str(member.id), "second change")
            raise RuntimeError("business step failed")

    outbox, _ = _counts(session)
    assert outbox == 1, "only the committed row survives; the failed one never landed"


def test_publisher_never_resurrects_rolled_back_rows(session, context, org_id) -> None:
    """AC1 boundary: running the publisher after a rollback publishes nothing."""
    member = _seed(session, org_id)
    with pytest.raises(RuntimeError):
        with audit_sdk.bound_context(context), audit_sdk.session_scope(session), session.begin():
            audit_sdk.record("member.activate", "member", str(member.id), "activate member")
            raise RuntimeError("business step failed")

    result = audit_sdk.publish_pending(session)
    outbox, log = _counts(session)
    assert result.published == 0
    assert (outbox, log) == (0, 0)


def test_committed_row_is_published_exactly_once(session, context, org_id) -> None:
    """AC1 boundary: after a real commit the row does reach the audit table."""
    member = _seed(session, org_id)
    with audit_sdk.bound_context(context), audit_sdk.session_scope(session), session.begin():
        audit_sdk.record("member.activate", "member", str(member.id), "activate member")

    first = audit_sdk.publish_pending(session)
    second = audit_sdk.publish_pending(session)
    _, log = _counts(session)
    assert first.published == 1
    assert second.published == 0
    assert log == 1, "a second publisher pass must not duplicate the row"
