"""AC2: the client IP is stored only as a salted SHA-256 digest."""

from __future__ import annotations

import hashlib
import uuid

import pytest
from sqlalchemy import String, func, select
from sqlalchemy.orm import Session

import audit_sdk

PLAINTEXT_IP = "203.0.113.42"


def _expected_digest(ip: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{ip}".encode()).hexdigest()


def _stage(session: Session, context, *, action: str = "member.activate") -> None:
    with audit_sdk.bound_context(context), audit_sdk.session_scope(session), session.begin():
        audit_sdk.record(action, "member", str(uuid.uuid4()), "activate member")


def test_stored_digest_matches_recomputation(session, context, audit_salt: str) -> None:
    """AC2: the same salt recomputes the stored digest byte for byte."""
    _stage(session, context)
    row = session.scalars(select(audit_sdk.AuditOutbox)).one()
    assert row.client_ip_digest == _expected_digest(PLAINTEXT_IP, audit_salt)
    assert row.client_ip_algorithm == "sha256+salt:v1"
    assert len(row.client_ip_digest or "") == 64


def test_no_column_anywhere_holds_the_plaintext_ip(session, context) -> None:
    """AC2: scan every text column of both tables for the literal address."""
    _stage(session, context)
    audit_sdk.publish_pending(session)

    hits: list[str] = []
    for model in (audit_sdk.AuditOutbox, audit_sdk.AuditLog):
        columns = [
            c
            for c in model.__table__.columns
            if isinstance(c.type, String) or c.type.__class__.__name__ == "Text"
        ]
        for column in columns:
            leaked = session.scalar(
                select(func.count())
                .select_from(model)
                .where(column.like(f"%{PLAINTEXT_IP}%"))
            )
            if leaked:
                hits.append(f"{model.__tablename__}.{column.name}")
    assert hits == [], f"plaintext IP found in columns: {hits}"


def test_digest_is_salt_dependent(session, context, audit_salt: str) -> None:
    """AC2 boundary: a different salt yields a different digest for the same IP."""
    _stage(session, context)
    row = session.scalars(select(audit_sdk.AuditOutbox)).one()
    other_salt_digest = hashlib.sha256(f"another-salt-value-019283:{PLAINTEXT_IP}".encode()).hexdigest()
    assert row.client_ip_digest != other_salt_digest


def test_missing_ip_stores_null_digest(session, context) -> None:
    """AC2 boundary: without a parseable address nothing readable is invented."""
    anonymous = context.with_overrides(client_ip="not-an-ip")
    _stage(session, anonymous)
    row = session.scalars(select(audit_sdk.AuditOutbox)).one()
    assert row.client_ip_digest is None


def test_missing_salt_refuses_to_write(session, context, audit_salt: str, monkeypatch) -> None:
    """AC2 boundary: no salt means no audit row, instead of an unsalted digest."""
    monkeypatch.delenv(audit_sdk.IP_SALT_ENV, raising=False)
    with pytest.raises(audit_sdk.AuditConfigError):
        _stage(session, context)


def test_forwarded_for_chain_uses_the_trusted_hop() -> None:
    """AC2 boundary: a client cannot choose its own audit fingerprint."""
    chain = "198.51.100.7, 203.0.113.42"
    assert audit_sdk.split_forwarded_for(chain, trusted_hops=1) == PLAINTEXT_IP
    assert audit_sdk.split_forwarded_for(chain, trusted_hops=0) == "198.51.100.7"
    assert audit_sdk.split_forwarded_for(None, trusted_hops=1) is None


def test_digest_normalises_ipv6_and_port_forms() -> None:
    """AC2 boundary: the same peer hashes identically however the edge spells it."""
    salt = "unit-test-salt-2f8c41d9b7a3"
    assert audit_sdk.ip_digest("2001:db8::1", salt) == audit_sdk.ip_digest("[2001:db8::1]:443", salt)
    assert audit_sdk.ip_digest(PLAINTEXT_IP, salt) == audit_sdk.ip_digest(f"{PLAINTEXT_IP}:51234", salt)
