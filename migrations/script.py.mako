"""Migration script template."""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "${up_revision}"
down_revision: str | None = "${down_revision | comma,n}"
branch_labels: str | Sequence[str] | None = "${branch_labels | comma,n}"
depends_on: str | Sequence[str] | None = "${depends_on | comma,n}"


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
