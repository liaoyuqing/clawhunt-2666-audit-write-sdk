"""FastAPI wiring: bind the audit context once per request.

The middleware below is the only place that touches raw headers. Everything
deeper in the stack calls :func:`audit_sdk.record` and gets tenant, actor,
request id and the salted IP digest for free.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

import audit_sdk
from audit_sdk import AuditContext, bound_context, context_from_headers, session_scope

from .database import session_factory
from .iam_stub import IdentityError, resolve_identity
from .models import Member

TRUSTED_PROXY_HOPS = 1

app = FastAPI(title="audit write SDK demo")


def _peer_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def get_session() -> Iterator[Session]:
    """Yield a session and always close it; committing is the caller's job."""
    session = session_factory()
    try:
        yield session
    finally:
        session.close()


def get_context(request: Request) -> AuditContext:
    """Return the context bound for this request."""
    return request.state.audit_context  # type: ignore[no-any-return]


@app.middleware("http")
async def bind_audit_context(request: Request, call_next):  # type: ignore[no-untyped-def]
    """Attach tenant, actor and the salted-IP source to the request scope.

    Tenant and actor come from IAM, the address from the transport after the
    trusted proxy hops are skipped. Binding happens once here so that no
    inner layer has to remember to pass them along.
    """
    token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    try:
        identity = resolve_identity(token)
    except IdentityError as exc:
        return JSONResponse(status_code=401, content={"detail": str(exc)})
    ctx = context_from_headers(
        request.headers,
        peer_ip=_peer_ip(request),
        org_id=identity.org_id,
        site_id=identity.site_id,
        actor=identity.actor,
        trusted_hops=TRUSTED_PROXY_HOPS,
    )
    request.state.audit_context = ctx
    with bound_context(ctx):
        return await call_next(request)


@app.post("/members/{member_id}/activate")
def activate_member(
    member_id: uuid.UUID,
    request: Request,
    fail: bool = False,
    session: Session = Depends(get_session),
) -> dict[str, object]:
    """Activate a member and stage one audit row in the same transaction.

    ``fail=1`` raises right after the audit row was staged, which is how the
    rollback guarantee is demonstrated without touching the code.
    """
    ctx: AuditContext = request.state.audit_context
    with bound_context(ctx), session_scope(session), session.begin():
        member = session.get(Member, member_id)
        if member is None:
            raise HTTPException(status_code=404, detail="member not found")
        previous = {"status": member.status, "stage": member.stage, "owner": member.owner}
        member.status = "active"
        member.stage = "member"
        audit_sdk.record(
            "member.activate",
            "member",
            str(member.id),
            "activate member",
            before=previous,
            after={
                "status": "active",
                "stage": "member",
                "owner": member.owner,
                "phone": member.phone,
                "amount_cents": member.amount_cents,
                "internal_note": member.internal_note,
            },
        )
        if fail:
            raise RuntimeError("business step failed after the audit row was staged")
    return {"member_id": str(member_id), "status": "active", "audited": True}


@app.get("/audit/{org_id}")
def list_audit(org_id: uuid.UUID, session: Session = Depends(get_session)) -> dict[str, object]:
    """Return the published audit rows of one tenant, newest first."""
    rows = session.execute(audit_sdk.select_audit_for_org(org_id)).scalars().all()
    return {
        "org_id": str(org_id),
        "rows": [
            {
                "action": row.action,
                "object_type": row.object_type,
                "object_id": row.object_id,
                "actor": row.actor,
                "request_id": row.request_id,
                "client_ip_digest": row.client_ip_digest,
                "diff": row.diff,
            }
            for row in rows
        ],
    }
