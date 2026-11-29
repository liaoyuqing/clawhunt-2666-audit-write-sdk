"""End-to-end wiring test: the FastAPI middleware binds what record() needs."""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

import audit_sdk
from examples import app as demo_app
from examples import database
from examples.iam_stub import DEMO_ORG_ID
from examples.models import Member

PEER_IP = "203.0.113.42"

# The in-process test client reports the literal host name "testclient" as the
# peer, which is not an address. Requests therefore carry the address in the
# forwarding header, exactly as they do behind the real reverse proxy, and the
# middleware is configured with one trusted hop.
AUTH = {
    "Authorization": "Bearer demo-alice",
    "X-Forwarded-For": PEER_IP,
}


@pytest.fixture()
def client(engine) -> Iterator[TestClient]:
    """Wire the demo app to the test database and clear the tables."""
    from tests.conftest import truncate_all

    truncate_all(engine)
    database.session_factory.configure(bind=engine)
    with TestClient(demo_app.app, raise_server_exceptions=False) as test_client:
        yield test_client


def _seed_member(client: TestClient) -> uuid.UUID:
    factory = database.session_factory
    with factory() as session:
        member = Member(
            id=uuid.uuid4(),
            org_id=DEMO_ORG_ID,
            name="Demo Member A",
            status="pending",
            stage="lead",
            owner="user:alice",
            phone="13800000000",
            amount_cents=125000,
            internal_note="private note",
        )
        session.add(member)
        session.commit()
        return member.id


def test_activation_writes_one_audit_row(client: TestClient, audit_salt: str) -> None:
    """A successful request leaves one staging row carrying the whole context."""
    member_id = _seed_member(client)
    response = client.post(
        f"/members/{member_id}/activate",
        headers={**AUTH, "X-Request-Id": "req-api-1"},
    )
    assert response.status_code == 200, response.text

    with database.session_factory() as session:
        row = session.scalars(select(audit_sdk.AuditOutbox)).one()
        assert row.org_id == DEMO_ORG_ID
        assert row.actor == "user:alice"
        assert row.request_id == "req-api-1"
        assert row.action == "member.activate"
        expected = hashlib.sha256(f"{audit_salt}:{PEER_IP}".encode()).hexdigest()
        assert row.client_ip_digest == expected
        assert row.diff["changed_fields"] == ["amount_cents", "phone", "stage", "status"]
        assert "13800000000" not in str(row.diff)
        assert "125000" not in str(row.diff)


def test_failed_request_leaves_no_audit_row(client: TestClient) -> None:
    """AC1 through the real HTTP stack: a 500 must not leave an audit row."""
    member_id = _seed_member(client)
    response = client.post(f"/members/{member_id}/activate?fail=1", headers=AUTH)
    assert response.status_code == 500

    with database.session_factory() as session:
        staged = session.scalar(select(func.count()).select_from(audit_sdk.AuditOutbox))
        published = session.scalar(select(func.count()).select_from(audit_sdk.AuditLog))
        member = session.get(Member, member_id)
        assert (staged, published) == (0, 0)
        assert member is not None and member.status == "pending"


def test_request_without_token_is_rejected(client: TestClient) -> None:
    """Identity is mandatory; the middleware answers before any write."""
    response = client.post(f"/members/{uuid.uuid4()}/activate")
    assert response.status_code == 401


def test_forwarded_chain_is_resolved_through_the_trusted_hop(client: TestClient, audit_salt: str) -> None:
    """A client-supplied prefix must not become the audited address."""
    member_id = _seed_member(client)
    response = client.post(
        f"/members/{member_id}/activate",
        headers={
            "Authorization": "Bearer demo-alice",
            "X-Forwarded-For": f"198.51.100.7, {PEER_IP}",
        },
    )
    assert response.status_code == 200
    with database.session_factory() as session:
        row = session.scalars(select(audit_sdk.AuditOutbox)).one()
        spoofed = hashlib.sha256(f"{audit_salt}:198.51.100.7".encode()).hexdigest()
        genuine = hashlib.sha256(f"{audit_salt}:{PEER_IP}".encode()).hexdigest()
        assert row.client_ip_digest == genuine
        assert row.client_ip_digest != spoofed


def test_published_row_is_readable_through_the_api(client: TestClient) -> None:
    """The demo read endpoint returns the published row with its digest."""
    member_id = _seed_member(client)
    client.post(f"/members/{member_id}/activate", headers=AUTH)
    with database.session_factory() as session:
        audit_sdk.publish_pending(session)
    response = client.get(f"/audit/{DEMO_ORG_ID}", headers=AUTH)
    assert response.status_code == 200
    rows = response.json()["rows"]
    assert len(rows) == 1
    assert len(rows[0]["client_ip_digest"]) == 64
    assert "13800000000" not in str(rows[0]["diff"])
    assert "private note" not in str(rows[0]["diff"])
