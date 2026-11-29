"""Request-context collection: tenant, actor, request id and IP resolution."""

from __future__ import annotations

import uuid

import pytest

import audit_sdk


def test_context_carries_every_collected_field(session, context) -> None:
    """A bound context is what record() reads; nothing is passed per call."""
    with audit_sdk.bound_context(context):
        current = audit_sdk.require_context()
    assert current == context
    assert current.actor == "user:tester"
    assert current.request_id == "req-0001"
    assert current.org_id == uuid.UUID("11111111-1111-4111-8111-111111111111")


def test_context_is_restored_after_the_block() -> None:
    """Contextvars must not leak between requests served by the same thread."""
    ctx = audit_sdk.AuditContext(actor="user:temp")
    with audit_sdk.bound_context(ctx):
        assert audit_sdk.current_context() is ctx
    assert audit_sdk.current_context() is None


def test_record_without_context_fails_loudly(session) -> None:
    """A missing context is an error, not an unattributed audit row."""
    with pytest.raises(audit_sdk.AuditContextError, match="no audit context is bound"):
        audit_sdk.record("member.update", "member", "abc", "update member")


def test_record_without_session_fails_loudly(context) -> None:
    """A missing session is an error: a private session would break AC1."""
    with audit_sdk.bound_context(context):
        with pytest.raises(audit_sdk.AuditContextError, match="needs the business session"):
            audit_sdk.record("member.update", "member", "abc", "update member")


def test_headers_produce_a_complete_context() -> None:
    """The edge only needs headers plus the identity resolved by IAM."""
    headers = {
        "X-Request-Id": "req-77",
        "X-Forwarded-For": "198.51.100.7, 203.0.113.42",
    }
    ctx = audit_sdk.context_from_headers(
        headers,
        peer_ip="10.1.2.3",
        org_id=uuid.UUID("11111111-1111-4111-8111-111111111111"),
        site_id=uuid.UUID("22222222-2222-4222-8222-222222222222"),
        actor="user:edge",
        trusted_hops=1,
    )
    assert ctx.request_id == "req-77"
    assert ctx.client_ip == "203.0.113.42"
    assert ctx.actor == "user:edge"


def test_headers_without_forwarded_for_fall_back_to_the_peer() -> None:
    """Behind no proxy the transport address is the client address."""
    ctx = audit_sdk.context_from_headers({}, peer_ip="192.0.2.9", org_id=None, site_id=None, actor=None)
    assert ctx.client_ip == "192.0.2.9"
    assert ctx.request_id is None


def test_overrides_replace_selected_fields_only(context) -> None:
    """Background jobs add a known actor without dropping the rest."""
    updated = context.with_overrides(actor="system:worker")
    assert updated.actor == "system:worker"
    assert updated.org_id == context.org_id
    assert updated.client_ip == context.client_ip


def test_required_text_fields_are_validated(session, context) -> None:
    """Blank identifiers would make an audit row useless, so they are refused."""
    with audit_sdk.bound_context(context), audit_sdk.session_scope(session):
        with pytest.raises(audit_sdk.AuditContextError, match="action must be a non-empty string"):
            audit_sdk.record("   ", "member", "abc", "update member")


def test_summary_is_truncated_at_the_column_limit(session, context) -> None:
    """A runaway summary cannot exceed the column contract."""
    with audit_sdk.bound_context(context), audit_sdk.session_scope(session):
        row = audit_sdk.record("member.update", "member", "abc", "s" * 900)
    assert len(row.summary_text) == 500
