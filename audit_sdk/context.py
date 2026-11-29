"""Request-scoped audit context carried by :mod:`contextvars`.

The SDK must never ask business code to pass tenant, actor or request metadata
around by hand: one missing argument would silently produce an unattributed
audit row. Everything travelling with the request is therefore bound once at
the edge and read back here.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from sqlalchemy.orm import Session

from .errors import AuditContextError

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence


@dataclass(frozen=True, slots=True)
class AuditContext:
    """Immutable snapshot of the calling request.

    ``client_ip`` keeps the address exactly as the edge delivered it; it is
    turned into a salted digest at write time and never stored verbatim.
    """

    org_id: uuid.UUID | None = None
    site_id: uuid.UUID | None = None
    actor: str | None = None
    request_id: str | None = None
    client_ip: str | None = None

    def with_overrides(
        self,
        *,
        org_id: uuid.UUID | None = None,
        site_id: uuid.UUID | None = None,
        actor: str | None = None,
        request_id: str | None = None,
        client_ip: str | None = None,
    ) -> AuditContext:
        """Return a copy with the given fields replaced.

        Used by background jobs and message consumers that have no HTTP
        request but do have a known tenant and actor.
        """
        return replace(
            self,
            org_id=org_id if org_id is not None else self.org_id,
            site_id=site_id if site_id is not None else self.site_id,
            actor=actor if actor is not None else self.actor,
            request_id=request_id if request_id is not None else self.request_id,
            client_ip=client_ip if client_ip is not None else self.client_ip,
        )


_context: ContextVar[AuditContext | None] = ContextVar("audit_context", default=None)
_session: ContextVar[Session | None] = ContextVar("audit_session", default=None)


def current_context() -> AuditContext | None:
    """Return the bound context, or None outside a request."""
    return _context.get()


def require_context() -> AuditContext:
    """Return the bound context or fail loudly."""
    ctx = _context.get()
    if ctx is None:
        raise AuditContextError(
            "no audit context is bound; wrap the unit of work in audit.bound_context()"
        )
    return ctx


def current_session() -> Session | None:
    """Return the session bound to this context, or None."""
    return _session.get()


def require_session() -> Session:
    """Return the bound session, refusing to invent a new one.

    A fresh session would commit on a different connection and break the
    single-transaction guarantee that acceptance criterion 1 depends on.
    """
    session = _session.get()
    if session is None:
        raise AuditContextError(
            "no audit session is bound; open one with audit.session_scope(session)"
        )
    return session


@contextmanager
def bound_context(ctx: AuditContext) -> Iterator[AuditContext]:
    """Bind ``ctx`` for the duration of the block."""
    token = _context.set(ctx)
    try:
        yield ctx
    finally:
        _context.reset(token)


@contextmanager
def session_scope(session: Session) -> Iterator[Session]:
    """Bind ``session`` as the audit target for the duration of the block."""
    token = _session.set(session)
    try:
        yield session
    finally:
        _session.reset(token)


def split_forwarded_for(header_value: str | None, trusted_hops: int) -> str | None:
    """Return the client address from an ``X-Forwarded-For`` chain.

    ``trusted_hops`` is the number of proxies this deployment owns. Each of
    them appends the address it saw, so the trusted entries are the right-most
    ``trusted_hops`` ones; everything to the left was supplied by the caller
    and must not be trusted, otherwise a client could pick its own audit
    fingerprint. A ``trusted_hops`` of zero means the header is not trusted at
    all and only its left-most entry is used as a last resort.
    """
    if not header_value:
        return None
    parts = [part.strip() for part in header_value.split(",") if part.strip()]
    if not parts:
        return None
    if trusted_hops <= 0:
        return parts[0]
    index = max(0, len(parts) - min(trusted_hops, len(parts)))
    return parts[index]


def context_from_headers(
    headers: Mapping[str, str],
    *,
    peer_ip: str | None,
    org_id: uuid.UUID | None,
    site_id: uuid.UUID | None,
    actor: str | None,
    trusted_hops: int = 1,
    request_id_headers: Sequence[str] = ("x-request-id", "x-correlation-id"),
) -> AuditContext:
    """Build a context from raw request headers plus the identity resolved by IAM.

    ``org_id``/``site_id``/``actor`` are supplied by the identity layer (see
    ``examples/iam_stub.py`` for the documented integration point), never read
    from client-controlled headers.
    """
    lowered = {key.lower(): value for key, value in headers.items()}
    request_id = next(
        (lowered[name] for name in request_id_headers if lowered.get(name)),
        None,
    )
    forwarded = lowered.get("x-forwarded-for")
    client_ip = split_forwarded_for(forwarded, trusted_hops) or lowered.get("x-real-ip") or peer_ip
    return AuditContext(
        org_id=org_id,
        site_id=site_id,
        actor=actor,
        request_id=request_id,
        client_ip=client_ip,
    )

