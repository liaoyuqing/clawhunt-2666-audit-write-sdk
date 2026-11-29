"""Alembic environment: DSN and target metadata come from the SDK itself."""

from __future__ import annotations

import os

from alembic import context
from sqlalchemy import create_engine, pool

import audit_sdk

config = context.config

DSN_ENV = "AUDIT_DATABASE_DSN"
TARGET_METADATA = audit_sdk.Base.metadata


def _dsn() -> str:
    """Resolve the migration DSN, preferring an explicit -x override."""
    override = context.get_x_argument(as_dictionary=True).get("dsn")
    resolved = override or os.environ.get(DSN_ENV)
    if not resolved:
        raise RuntimeError(f"set {DSN_ENV} or pass -x dsn=<connection string>")
    return resolved


def run_migrations_offline() -> None:
    """Emit SQL to stdout without a live connection."""
    context.configure(
        url=_dsn(),
        target_metadata=TARGET_METADATA,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations against a live database."""
    engine = create_engine(_dsn(), poolclass=pool.NullPool, future=True)
    with engine.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=TARGET_METADATA,
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
