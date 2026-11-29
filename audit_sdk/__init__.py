"""Audit write SDK: request-scoped context, salted IP digest, transactional outbox.

Typical use inside a request handler::

    from audit_sdk import bound_context, context_from_headers, record, session_scope

    ctx = context_from_headers(headers, peer_ip=peer, org_id=org, site_id=site, actor=who)
    with bound_context(ctx), session_scope(db), db.begin():
        member.status = "active"
        record("member.activate", "member", str(member.id), "activate member",
               before={"status": "pending"}, after={"status": "active"})

If the block raises, the staged audit row is rolled back with the business row.
"""

from __future__ import annotations

from .config import IP_SALT_ENV, MIN_SALT_LENGTH, resolve_ip_salt
from .context import (
    AuditContext,
    bound_context,
    context_from_headers,
    current_context,
    require_context,
    require_session,
    session_scope,
    split_forwarded_for,
)
from .digest import DIGEST_ALGORITHM, ip_digest, normalize_client_ip
from .errors import (
    AuditConfigError,
    AuditContextError,
    AuditError,
    AuditWhitelistError,
)
from .fields import (
    DEFAULT_BUCKETED,
    DEFAULT_POLICY,
    DEFAULT_SENSITIVE,
    DEFAULT_WHITELIST,
    MONEY_BANDS,
    FieldPolicy,
    money_band,
)
from .models import AuditLog, AuditOutbox, Base, OrgScoped, utcnow
from .publisher import PublishResult, pending_select, publish_pending
from .queries import (
    count_audit_log,
    count_outbox,
    count_outbox_pending,
    select_audit_for_org,
)
from .recorder import (
    BULK_CHUNK_SIZE,
    MAX_IDENTIFIER_CHARS,
    MAX_SUMMARY_CHARS,
    AuditEntry,
    record,
    record_bulk,
    record_many,
)

__all__ = [
    "BULK_CHUNK_SIZE",
    "DIGEST_ALGORITHM",
    "MAX_IDENTIFIER_CHARS",
    "MAX_SUMMARY_CHARS",
    "DEFAULT_BUCKETED",
    "DEFAULT_POLICY",
    "DEFAULT_SENSITIVE",
    "DEFAULT_WHITELIST",
    "MONEY_BANDS",
    "IP_SALT_ENV",
    "MIN_SALT_LENGTH",
    "AuditConfigError",
    "AuditContext",
    "AuditContextError",
    "AuditEntry",
    "AuditError",
    "AuditLog",
    "AuditOutbox",
    "AuditWhitelistError",
    "Base",
    "FieldPolicy",
    "OrgScoped",
    "PublishResult",
    "bound_context",
    "context_from_headers",
    "count_audit_log",
    "count_outbox",
    "count_outbox_pending",
    "current_context",
    "ip_digest",
    "money_band",
    "normalize_client_ip",
    "pending_select",
    "publish_pending",
    "record",
    "record_bulk",
    "record_many",
    "require_context",
    "resolve_ip_salt",
    "require_session",
    "select_audit_for_org",
    "session_scope",
    "split_forwarded_for",
    "utcnow",
]

