"""Engine and session factory for the example app.

The DSN comes from ``AUDIT_DATABASE_DSN``; nothing is hard-coded so the same
code runs against a local instance and against the deployment.
"""

from __future__ import annotations

import os

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

DSN_ENV = "AUDIT_DATABASE_DSN"

_engine: Engine | None = None
session_factory: sessionmaker[Session] = sessionmaker(class_=Session, expire_on_commit=False)


def build_engine(dsn: str | None = None) -> Engine:
    """Create an engine from the environment or an explicit DSN."""
    resolved = dsn or os.environ.get(DSN_ENV)
    if not resolved:
        raise RuntimeError(f"{DSN_ENV} is not set")
    return create_engine(resolved, pool_pre_ping=True, future=True)


def configure(dsn: str | None = None) -> Engine:
    """Bind the module-level engine; call once at start-up."""
    global _engine
    _engine = build_engine(dsn)
    session_factory.configure(bind=_engine)
    return _engine


def get_engine() -> Engine:
    """Return the configured engine, or fail with a clear message."""
    if _engine is None:
        raise RuntimeError("database.configure() has not been called yet")
    return _engine
