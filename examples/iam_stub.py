"""Interface stub for S2-IAM (identity, roles and data scope).

The real IAM work order will expose a resolver that turns a bearer token into
the tenant, site and actor of the caller. Until it lands, this stub keeps the
integration point explicit so the swap is a one-line change in
``examples/app.py``.

Integration point: ``resolve_identity(bearer_token) -> Identity``.
The real implementation must verify the token signature and read the data
scope from IAM; it must never accept tenant identifiers from the client.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

# Fixed identifiers so the demo output and the tests are deterministic.
DEMO_ORG_ID = uuid.UUID("11111111-1111-4111-8111-111111111111")
DEMO_SITE_ID = uuid.UUID("22222222-2222-4222-8222-222222222222")


@dataclass(frozen=True, slots=True)
class Identity:
    """What IAM returns for an authenticated call."""

    org_id: uuid.UUID
    site_id: uuid.UUID
    actor: str


class IdentityError(Exception):
    """Raised when the caller cannot be authenticated."""


def resolve_identity(bearer_token: str | None) -> Identity:
    """Return the identity for a token, or raise ``IdentityError``.

    The stub accepts any non-empty token and always answers with the demo
    tenant. It exists to document the seam, not to authenticate anyone.
    """
    if not bearer_token:
        raise IdentityError("missing bearer token")
    actor = bearer_token.removeprefix("demo-")
    return Identity(org_id=DEMO_ORG_ID, site_id=DEMO_SITE_ID, actor=f"user:{actor}")
