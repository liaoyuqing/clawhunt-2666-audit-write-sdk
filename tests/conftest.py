"""Shared fixtures: a real database schema, truncated between tests.

The suite runs against whatever ``AUDIT_TEST_DSN`` points at. With no DSN it
falls back to a temporary SQLite file, so a fresh clone can run the whole
acceptance suite offline with no server and no network. The PostgreSQL 16
run recorded in ``docs/checks`` uses the same code path with a real server
behind it.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

import audit_sdk
from examples import database

TEST_IP_SALT = "unit-test-salt-2f8c41d9b7a3"


def _sqlite_dsn(tmp_dir: Path) -> str:
    """Build a file-backed SQLite DSN inside the session temporary directory."""
    target = (tmp_dir / "audit-self-test.db").as_posix()
    return f"sqlite+pysqlite:///{target}"


@pytest.fixture(scope="session")
def dsn(tmp_path_factory: pytest.TempPathFactory) -> str:
    """Return the database under test: explicit DSN, else offline SQLite."""
    explicit = os.environ.get("AUDIT_TEST_DSN")
    if explicit:
        return explicit
    return _sqlite_dsn(tmp_path_factory.mktemp("audit-db"))


@pytest.fixture(scope="session")
def engine(dsn: str) -> Iterator[Engine]:
    """Create the schema once per session from the ORM metadata."""
    eng = create_engine(dsn, pool_pre_ping=True, future=True)
    audit_sdk.Base.metadata.drop_all(eng)
    audit_sdk.Base.metadata.create_all(eng)
    database.session_factory.configure(bind=eng)
    yield eng
    eng.dispose()


@pytest.fixture(scope="session", autouse=True)
def audit_salt() -> Iterator[str]:
    """Provide a deterministic salt for every test in the session."""
    previous = os.environ.get(audit_sdk.IP_SALT_ENV)
    os.environ[audit_sdk.IP_SALT_ENV] = TEST_IP_SALT
    yield TEST_IP_SALT
    if previous is None:
        os.environ.pop(audit_sdk.IP_SALT_ENV, None)
    else:
        os.environ[audit_sdk.IP_SALT_ENV] = previous


def truncate_all(engine: Engine) -> None:
    """Empty every table this project owns, whichever dialect is in use."""
    with engine.begin() as conn:
        for table in reversed(audit_sdk.Base.metadata.sorted_tables):
            conn.execute(table.delete())


@pytest.fixture()
def session(engine: Engine) -> Iterator[Session]:
    """A session against a truncated schema, so every test starts at zero."""
    truncate_all(engine)
    factory = sessionmaker(bind=engine, class_=Session, expire_on_commit=False)
    db = factory()
    try:
        yield db
    finally:
        db.rollback()
        db.close()


@pytest.fixture()
def org_id() -> uuid.UUID:
    return uuid.UUID("11111111-1111-4111-8111-111111111111")


@pytest.fixture()
def site_id() -> uuid.UUID:
    return uuid.UUID("22222222-2222-4222-8222-222222222222")


@pytest.fixture()
def context(org_id: uuid.UUID, site_id: uuid.UUID) -> audit_sdk.AuditContext:
    """A fully populated request context with a documentation-range peer IP."""
    return audit_sdk.AuditContext(
        org_id=org_id,
        site_id=site_id,
        actor="user:tester",
        request_id="req-0001",
        client_ip="203.0.113.42",
    )
