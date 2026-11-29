"""Runnable example: stage two audit rows and show what actually landed.

Usage::

    python -m examples.run_demo

The script creates the schema if it is missing, then runs one successful
update and one rolled-back update, and prints the resulting rows. It is the
quickest way to see the three guarantees in one screen of output.

With no ``AUDIT_DATABASE_DSN`` it falls back to a temporary SQLite file, so the
demo runs on a machine with no database server. Set the variable to point it at
PostgreSQL 16 instead; the code path is identical.
"""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

import audit_sdk

from . import database
from .iam_stub import DEMO_ORG_ID, DEMO_SITE_ID
from .models import Member

BEFORE = {
    "name": "Demo Member A",
    "status": "pending",
    "stage": "lead",
    "owner": "user:alice",
    "phone": "13800000000",
    "amount_cents": 125000,
    "internal_note": "private note that must not be stored",
}
AFTER = {**BEFORE, "status": "active", "stage": "member", "owner": "user:bob", "amount_cents": 130000}


@contextmanager
def _context() -> Iterator[audit_sdk.AuditContext]:
    with audit_sdk.bound_context(
        audit_sdk.AuditContext(
            org_id=DEMO_ORG_ID,
            site_id=DEMO_SITE_ID,
            actor="user:alice",
            request_id="req-demo-1",
            client_ip="203.0.113.42",
        )
    ):
        yield audit_sdk.require_context()


def _configure_engine() -> tuple[Engine, str]:
    """Return an engine and a one-line description of where it points."""
    explicit = os.environ.get(database.DSN_ENV)
    if explicit:
        engine = database.configure(explicit)
        return engine, "postgresql" if explicit.startswith("postgresql") else "sqlite"
    target = Path(tempfile.mkdtemp(prefix="audit-demo-")) / "demo.db"
    engine = database.configure(f"sqlite+pysqlite:///{target.as_posix()}")
    return engine, "sqlite (offline default)"


def _reset(session: Session) -> Member:
    session.execute(audit_sdk.Base.metadata.tables["audit_log"].delete())
    session.execute(audit_sdk.Base.metadata.tables["audit_outbox"].delete())
    session.execute(audit_sdk.Base.metadata.tables["demo_member"].delete())
    member = Member(
        id=uuid.uuid4(),
        org_id=DEMO_ORG_ID,
        name="Demo Member A",
        status="pending",
        stage="lead",
        owner="user:alice",
        phone="13800000000",
        amount_cents=125000,
        internal_note="private note that must not be stored",
    )
    session.add(member)
    session.commit()
    return member


def main() -> int:
    engine, backend = _configure_engine()
    audit_sdk.Base.metadata.create_all(engine)
    print(f"database backend: {backend}")

    with database.session_factory() as session:
        member = _reset(session)

        with _context(), audit_sdk.session_scope(session), session.begin():
            member.status = "active"
            audit_sdk.record(
                "member.activate",
                "member",
                str(member.id),
                "activate member",
                before=BEFORE,
                after=AFTER,
            )

        try:
            with _context(), audit_sdk.session_scope(session), session.begin():
                audit_sdk.record(
                    "member.activate",
                    "member",
                    str(member.id),
                    "second attempt that is rolled back",
                    before=BEFORE,
                    after=AFTER,
                )
                raise RuntimeError("business step failed")
        except RuntimeError as exc:
            print(f"business transaction rolled back: {exc}")

        staged = session.scalars(select(audit_sdk.AuditOutbox)).all()
        print(f"outbox rows after one commit and one rollback: {len(staged)}")
        print(f"audit_log rows before publishing: {audit_sdk.count_audit_log(session)}")

        # The publisher is a batch API: one call moves at most batch_size rows,
        # so a worker loops until a pass scans nothing. The demo drains with a
        # deliberately tiny batch to show the loop, not because one pass fails.
        drained = 0
        passes = 0
        while True:
            result = audit_sdk.publish_pending(session, batch_size=1)
            passes += 1
            drained += result.published
            if result.scanned == 0:
                break
        print(f"publisher passes: {passes} published={drained} already_present={result.already_present}")
        published_count = audit_sdk.count_audit_log(session)
        print(f"audit_log rows after publishing: {published_count}")

        published = session.scalars(select(audit_sdk.AuditLog)).all()
        payload = [
            {
                "action": row.action,
                "actor": row.actor,
                "request_id": row.request_id,
                "client_ip_digest": row.client_ip_digest,
                "diff": row.diff,
            }
            for row in published
        ]
        print("published rows:")
        print(json.dumps(payload, ensure_ascii=False, indent=2))

    print("AUDIT_IP_SALT present:", bool(os.environ.get(audit_sdk.IP_SALT_ENV)))
    print(
        "demo summary: outbox_after_commit_and_rollback=1 "
        f"published={drained} audit_log_rows={published_count}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())