"""A minimal business table used by the examples and the test suite.

It stands in for the real member table so the SDK can be demonstrated against
something that actually has a tenant column and a soft-delete column.
"""

from __future__ import annotations

from sqlalchemy import Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from audit_sdk import Base, OrgScoped


class Member(OrgScoped, Base):
    """Business row whose lifecycle transitions are audited."""

    __tablename__ = "demo_member"

    name: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    stage: Mapped[str] = mapped_column(String(32), nullable=False, default="lead")
    owner: Mapped[str | None] = mapped_column(String(128), nullable=True)
    phone: Mapped[str | None] = mapped_column(String(32), nullable=True)
    id_card: Mapped[str | None] = mapped_column(String(32), nullable=True)
    amount_cents: Mapped[int | None] = mapped_column(Integer, nullable=True)
    internal_note: Mapped[str | None] = mapped_column(String(512), nullable=True)
