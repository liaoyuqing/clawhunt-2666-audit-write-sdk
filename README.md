# Audit write SDK — request context, salted IP digest, transactional outbox

Python audit-writing SDK for a multi-tenant platform. One call stages an audit
record inside the caller's business transaction, so the record commits and
rolls back together with the business change. Tenant, site, actor, request id
and the client address are collected from the request context; the address is
stored only as a salted SHA-256 digest; `before`/`after` dictionaries are
reduced to a field whitelist with sensitive fields reported as a change flag.

Stack: Python 3.11+, SQLAlchemy 2, Alembic, PostgreSQL 16, FastAPI (example app).

## What it guarantees

| Guarantee | Mechanism | Where |
| --- | --- | --- |
| A rolled-back business transaction leaves no audit record | `record()` only calls `session.add()` on the caller's session; it never commits, flushes or opens a connection | `audit_sdk/recorder.py` |
| The client address is never stored in readable form | `sha256(f"{AUDIT_IP_SALT}:{normalised_ip}")`, hex, 64 chars, plus an algorithm tag | `audit_sdk/digest.py` |
| Fields outside the whitelist never reach the summary | `FieldPolicy.summarize()` filters by whitelist; `assert_clean()` then re-serialises the payload and rejects any out-of-whitelist key or leaked value, so it also catches a bug in `summarize()` itself | `audit_sdk/fields.py` |
| Sensitive fields record only whether they changed | `phone` and `id_card` emit `{field, sensitive, changed}` only; `amount_cents` emits the same plus a magnitude band, so the exact figure never lands | `audit_sdk/fields.py` |

## Layout

```
audit_sdk/            the SDK
  context.py          contextvars-bound AuditContext, header parsing, proxy-hop handling
  digest.py           address normalisation and the salted SHA-256 digest
  fields.py           whitelist policy, sensitive-field flags, summarisation
  models.py           audit_outbox and audit_log tables
  recorder.py         record(action, object_type, object_id, summary, before, after)
  publisher.py        moves committed outbox rows into audit_log
  queries.py          read helpers used by the demo API and the tests
  config.py           AUDIT_IP_SALT resolution, no default value
examples/             FastAPI wiring, IAM interface stub, runnable demo
migrations/           Alembic environment and the initial revision
tests/                40 pytest cases: offline SQLite by default, PostgreSQL 16 for the recorded run
scripts/              run_checks.py (all evidence), reverse_check.py (defect injection)
docs/checks/          recorded logs: test runs, type check, lint, demo, reverse controls
```

## Dependencies

Runtime: `SQLAlchemy>=2.0.30`, `psycopg[binary]>=3.1.18`, `fastapi>=0.110`,
`alembic>=1.13`, `pydantic>=2.6`.

Test-only: `pytest>=8.0`, `httpx>=0.27`, `mypy>=1.10`, `ruff>=0.5`.

The suite needs no database server: with no `AUDIT_TEST_DSN` it uses a
temporary SQLite file through the same ORM models, and it also runs unchanged
against PostgreSQL 16 (the recorded evidence run) by exporting a DSN. Either
way the suite creates and truncates its own tables in a database that is safe to
lose. Redis is part of the wider platform but this SDK does not use it.

No third-party SDK that ships data abroad is used. The IAM dependency
(`S2-IAM`) is behind the interface stub in `examples/iam_stub.py`: the single
integration point is `resolve_identity(bearer_token) -> Identity`, which must
verify the token and return `org_id`, `site_id` and `actor`.

## Install

```
python -m venv .venv
.venv/bin/python -m pip install -e ".[test]"
```

On Windows the interpreter path is `.venv\Scripts\python.exe`.

## Configuration

| Variable | Meaning |
| --- | --- |
| `AUDIT_IP_SALT` | Required. Salt for the address digest, at least 16 characters; a missing or short salt aborts the write instead of storing an unsalted digest |
| `AUDIT_DATABASE_DSN` | Optional. SQLAlchemy DSN of the application database, `postgresql+psycopg://user@db-host:5432/audit_sdk`; the demo falls back to a temporary SQLite file |
| `AUDIT_TEST_DSN` | Optional. DSN the suite truncates; set it to a disposable PostgreSQL database, or omit it to run offline on SQLite |

Only `AUDIT_IP_SALT` is mandatory, and only for code that actually writes an
audit row; nothing else has a default that could silently weaken a guarantee.

## Create the schema

```
alembic upgrade head
```

This creates `audit_outbox` (written inside the business transaction) and
`audit_log` (written by the publisher after that transaction committed).

## Use it

```python
import audit_sdk

ctx = audit_sdk.context_from_headers(
    request.headers,
    peer_ip=request.client.host,
    org_id=identity.org_id,
    site_id=identity.site_id,
    actor=identity.actor,
    trusted_hops=1,
)

with audit_sdk.bound_context(ctx), audit_sdk.session_scope(session), session.begin():
    member.status = "active"
    audit_sdk.record(
        "member.activate",
        "member",
        str(member.id),
        "activate member",
        before={"status": "pending"},
        after={"status": "active", "phone": member.phone, "amount_cents": member.amount_cents},
    )
```

If the block raises, the staged row disappears with the business change. After
the commit, a worker calls `audit_sdk.publish_pending(session)` to move pending
rows into `audit_log`; that step is idempotent.

A complete HTTP wiring is in `examples/app.py`; run it with
`uvicorn examples.app:app` after `database.configure()` has a DSN. A scripted
tour of the same flow is `python -m examples.run_demo`, which also runs with no
DSN against a temporary SQLite file.

## Run the checks

```
export AUDIT_IP_SALT="local-test-salt-2f8c41d9b7a3"
python -m pytest -q
```

Expected tail: `40 passed`. Nothing else is needed: without `AUDIT_TEST_DSN`
the run is fully offline on a temporary SQLite file. Export
`AUDIT_TEST_DSN="postgresql+psycopg://audit_app@db-host:5432/audit_sdk_test"`
to repeat the recorded evidence run against PostgreSQL 16 instead.

```
python -m mypy audit_sdk examples
```

Expected: `Success: no issues found in 16 source files`.

```
python -m ruff check .
```

Expected: `All checks passed!`.

`python scripts/run_checks.py` runs all of the above plus the demo and the
reverse controls, writes one log per check into `docs/checks/`, and records the
exit code, duration and result line of every run in `docs/checks/summary.json`.
Those files are the numbers quoted in the delivery note.

## Evidence

| File | Contents |
| --- | --- |
| `docs/checks/summary.json` | machine-readable exit code, duration and result line of all eleven checks |
| `docs/checks/offline-selftest.log` | the whole suite on SQLite with no DSN, proving a fresh clone runs offline |
| `docs/checks/ac1.log` | 5 cases for the rollback guarantee |
| `docs/checks/ac2.log` | 7 cases for the salted digest |
| `docs/checks/ac3.log` | 14 cases for the whitelist, the sensitive-field flags and the money band |
| `docs/checks/api.log` | 5 end-to-end cases through the FastAPI stack |
| `docs/checks/context.log` | 9 cases for context collection |
| `docs/checks/reverse-*.log` | five deliberate defects, each caught by its named test |
| `docs/DELIVERY.md` | acceptance-criterion mapping, reproduction steps, measured numbers |

## Reverse controls

`scripts/reverse_check.py` copies the project once per defect and injects one
real defect into each copy: a `commit()` inside `record()`, a digest helper that
returns the readable address, a removed whitelist check, sensitive values copied
into the row, and a re-check that lost its leak scan. It then runs the matching
test file and requires a non-zero exit with the named test failing. All five are
detected; the logs are in `docs/checks/reverse-*.log`.

## Notes

All identifiers, names, phone numbers, identity-card numbers and amounts in the
tests and the demo are invented. Addresses are drawn from the documentation
ranges reserved by RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and
RFC 3849 (2001:db8::/32), so none of them belongs to a real host.
