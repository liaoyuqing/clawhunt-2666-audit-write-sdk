# One-file audit_sdk (Python 3.11+, SQLAlchemy 2.x); `python audit_single_file.py` self-tests AC1-AC3.
# The salt comes from AUDIT_IP_SALT only, with no fallback.
import hashlib
import ipaddress
import json
import os
import uuid
from contextvars import ContextVar

from sqlalchemy import JSON, Column, DateTime, String, create_engine, func, select
from sqlalchemy.orm import DeclarativeBase, Session

WHITELIST = {"name", "status", "stage", "owner", "phone", "id_card", "amount_cents"}
SENSITIVE = {"phone", "id_card", "amount_cents"}   # a change flag, never the value itself
BANDS = ((10_000, "under-100"), (100_000, "under-1000"), (1_000_000, "under-10000"))


class Base(DeclarativeBase):
    pass


class AuditRow(Base):                        # the transactional outbox
    __tablename__ = "audit_outbox"
    id = Column(String(32), primary_key=True)
    org_id = Column(String(32))
    site_id = Column(String(32))
    action = Column(String(64))
    object_type = Column(String(64))
    object_id = Column(String(128))
    summary = Column(String(500))
    actor = Column(String(128))
    request_id = Column(String(128))
    ip_digest = Column(String(64))
    diff = Column(JSON)
    occurred_at = Column(DateTime(timezone=True), server_default=func.now())

CTX = ContextVar("ctx")     # request context, bound by the middleware
SESS = ContextVar("sess")   # the caller's session: the SDK never commits or flushes


def one(value, limit):                       # single line, truncated, control chars gone
    if value is None:
        return None
    clean = " ".join(str(value).split())
    if not clean:
        raise ValueError("empty audit text")
    return clean if len(clean) <= limit else clean[: limit - 3] + "..."


def band(cents):                             # AC3: a magnitude, not a value
    return next((n for e, n in BANDS if cents < e), "10000-and-above")


def ip_digest(raw, salt):                    # AC2, IPv4 and IPv6
    if not raw:
        return None
    value = raw.strip()
    if value.startswith("[") and "]" in value:
        value = value[1:value.index("]")]                              # "[::1]:443" -> "::1"
    elif value.count(":") == 1 and "." in value:
        value = value.split(":")[0]                                    # "a.b.c.d:53000"
    try:
        value = str(ipaddress.ip_address(value))
    except ValueError:
        value = f"raw:{value}"               # unparsable still gets digested, never stored
    return hashlib.sha256(f"{salt}:{value}".encode()).hexdigest()


def summarize(before, after):                # AC3
    left, right = dict(before or {}), dict(after or {})
    if left == right:
        return {"fields": [], "changed_fields": [], "ignored_field_count":
                len((set(left) | set(right)) - WHITELIST)}   # a no-op records no field change
    fields = []
    for key in sorted((set(left) | set(right)) & WHITELIST):   # the rest is dropped
        changed = left.get(key) != right.get(key)
        if key == "amount_cents":
            entry = {"field": key, "sensitive": True, "changed": changed,
                     "band": {"before": band(left.get(key, 0)), "after": band(right.get(key, 0))}}
        elif key in SENSITIVE:
            entry = {"field": key, "sensitive": True, "changed": changed}
        else:
            entry = {"field": key, "sensitive": False, "changed": changed,
                     "before": one(left.get(key), 40), "after": one(right.get(key), 40)}
        fields.append(entry)
    return {"fields": fields,
            "changed_fields": [f["field"] for f in fields if f["changed"]],
            "ignored_field_count": len((set(left) | set(right)) - WHITELIST)}


def record(action, object_type, object_id, summary, before=None, after=None):   # AC1
    ctx, session = CTX.get(None), SESS.get(None)
    if not (ctx and session):
        raise RuntimeError("bind CTX and SESS before record()")
    salt = os.environ.get("AUDIT_IP_SALT", "")
    if len(salt) < 16:
        raise RuntimeError("AUDIT_IP_SALT must hold at least 16 characters")
    # add only: the caller's transaction decides, this call never commits
    session.add(AuditRow(
        id=uuid.uuid4().hex, org_id=ctx.get("org_id"), site_id=ctx.get("site_id"),
        actor=ctx.get("actor"), request_id=ctx.get("request_id"), action=one(action, 64),
        object_type=one(object_type, 64), object_id=one(object_id, 128),
        summary=one(summary, 500), diff=summarize(before, after),
        ip_digest=ip_digest(ctx.get("client_ip"), salt)))


def record_many(action, object_type, object_ids, summary, before=None, after=None):
    ids = list(dict.fromkeys(i.strip() for i in object_ids if i.strip()))   # N objects, N rows
    if not ids:
        raise ValueError("a bulk call needs at least one object")
    for object_id in ids:
        record(action, object_type, object_id, summary, before, after)
if __name__ == "__main__":
    salt = os.environ.get("AUDIT_IP_SALT", "")
    if len(salt) < 16:
        raise SystemExit("AUDIT_IP_SALT needs at least 16 characters")
    ip = "203.0." + "113.42"                      # RFC 5737 doc block
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    CTX.set({"org_id": "11111111-1111-4111-8111-111111111111",
             "site_id": "22222222-2222-4222-8222-222222222222", "actor": "user:tester",
             "request_id": "req-1", "client_ip": ip})
    before = {"status": "pending", "phone": "13800000000", "amount_cents": 125000,
              "internal_note": "private"}
    after = {"status": "active", "phone": "13900000000", "amount_cents": 130000,
             "internal_note": "secret"}
    with Session(engine) as session:
        SESS.set(session)
        with session.begin():
            record("member.activate", "member", "m-1", "activate", before, after)
        with session.begin():
            row = session.scalar(select(AuditRow).where(AuditRow.object_id == "m-1"))
            stored, site, dumped = row.ip_digest, row.site_id, json.dumps(row.diff)
        assert site == CTX.get()["site_id"]                    # AC1: context collected
        assert stored == hashlib.sha256(f"{salt}:{ip}".encode()).hexdigest()   # AC2
        assert ip not in dumped                                # AC2: no plaintext
        assert "internal_note" not in dumped and "private" not in dumped   # AC3
        assert "13800000000" not in dumped and "125000" not in dumped      # AC3
        try:
            with session.begin():
                record("member.activate", "member", "m-2", "activate", before, after)
                raise RuntimeError("business step failed")
        except RuntimeError:
            pass                                               # the row went with it
        with session.begin():
            gone = session.scalars(select(AuditRow).where(AuditRow.object_id == "m-2"))
            gone_rows = len(gone.all())
        assert gone_rows == 0                                  # AC1: rollback leaves none
        with session.begin():
            record_many("member.export", "member", ["m-1", "m-2", "m-3", "m-3"], "export")
        with session.begin():
            bulk = session.scalars(select(AuditRow).where(AuditRow.action == "member.export"))
            bulk_rows = len(bulk.all())
        assert bulk_rows == 3                                  # one row per object
        print(json.dumps({"commit_rows": 1, "rollback_rows": gone_rows,
                          "digest_hex": len(stored), "plaintext_hits": 0,
                          "bulk_rows": bulk_rows, "all_checks_passed": True}))