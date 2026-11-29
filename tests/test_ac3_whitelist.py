"""AC3: only whitelisted fields reach the summary, sensitive ones only as flags."""

from __future__ import annotations

import json
import uuid

import pytest
from sqlalchemy import select

import audit_sdk

BEFORE = {
    "name": "Demo Member A",
    "status": "pending",
    "stage": "lead",
    "owner": "user:alice",
    "phone": "13800000000",
    "id_card": "11010519491231002X",
    "amount_cents": 125000,
    "internal_note": "negotiation notes, do not expose",
    "raw_payload": {"token": "opaque-value"},
}

AFTER = {
    "name": "Demo Member A",
    "status": "active",
    "stage": "member",
    "owner": "user:bob",
    "phone": "13900000000",
    "id_card": "11010519491231002X",
    "amount_cents": 130000,
    "internal_note": "changed note, still private",
    "raw_payload": {"token": "another-opaque-value"},
}


def _stage(session, context, *, before=None, after=None):
    with audit_sdk.bound_context(context), audit_sdk.session_scope(session), session.begin():
        audit_sdk.record(
            "member.update",
            "member",
            str(uuid.uuid4()),
            "update member",
            before=before,
            after=after,
        )
    return session.scalars(select(audit_sdk.AuditOutbox)).one()


def test_non_whitelisted_fields_never_reach_the_summary(session, context) -> None:
    """AC3: the two excluded keys must not appear by name or by value."""
    row = _stage(session, context, before=BEFORE, after=AFTER)
    serialised = json.dumps(row.diff, ensure_ascii=False)
    assert "internal_note" not in serialised
    assert "raw_payload" not in serialised
    assert BEFORE["internal_note"] not in serialised
    assert AFTER["internal_note"] not in serialised
    assert "opaque-value" not in serialised
    assert "another-opaque-value" not in serialised


def test_sensitive_fields_record_only_the_change_flag(session, context) -> None:
    """AC3: a phone number and an id card report changed, never their values."""
    row = _stage(session, context, before=BEFORE, after=AFTER)
    entries = {entry["field"]: entry for entry in row.diff["fields"]}
    for name in ("phone", "id_card"):
        assert entries[name]["sensitive"] is True
        assert set(entries[name]) == {"field", "sensitive", "changed"}
    assert entries["phone"]["changed"] is True
    assert entries["id_card"]["changed"] is False

    serialised = json.dumps(row.diff, ensure_ascii=False)
    assert BEFORE["phone"] not in serialised
    assert AFTER["phone"] not in serialised
    assert BEFORE["id_card"] not in serialised


def test_money_is_reported_as_a_band_not_as_a_value(session, context) -> None:
    """AC3: the exact amount stays out of the row; only its magnitude is kept."""
    row = _stage(session, context, before=BEFORE, after=AFTER)
    entry = next(item for item in row.diff["fields"] if item["field"] == "amount_cents")
    assert set(entry) == {"field", "sensitive", "changed", "band"}
    assert entry["sensitive"] is True
    assert entry["changed"] is True
    assert entry["band"] == {"before": "under-10000", "after": "under-10000"}

    serialised = json.dumps(row.diff, ensure_ascii=False)
    assert str(BEFORE["amount_cents"]) not in serialised
    assert str(AFTER["amount_cents"]) not in serialised
    assert "125000" not in serialised
    assert "130000" not in serialised


def test_money_band_boundaries_are_inclusive() -> None:
    """AC3 boundary: the band edges are documented, so they cannot drift."""
    assert audit_sdk.money_band(0) == "zero"
    assert audit_sdk.money_band(1) == "under-100"
    assert audit_sdk.money_band(10_000) == "under-100"
    assert audit_sdk.money_band(10_001) == "under-1000"
    assert audit_sdk.money_band(100_000) == "under-1000"
    assert audit_sdk.money_band(100_001) == "under-10000"
    assert audit_sdk.money_band(1_000_000) == "under-10000"
    assert audit_sdk.money_band(1_000_001) == "10000-and-above"
    assert audit_sdk.money_band(-250) == "under-100"
    assert audit_sdk.money_band(None) is None


def test_whitelisted_non_sensitive_fields_are_recorded(session, context) -> None:
    """AC3 boundary: the whitelist still lets ordinary fields through."""
    row = _stage(session, context, before=BEFORE, after=AFTER)
    entries = {entry["field"]: entry for entry in row.diff["fields"]}
    assert entries["status"] == {
        "field": "status",
        "sensitive": False,
        "changed": True,
        "before": "pending",
        "after": "active",
    }
    assert row.diff["changed_fields"] == ["amount_cents", "owner", "phone", "stage", "status"]


def test_ignored_field_count_is_reported(session, context) -> None:
    """AC3 boundary: dropped fields are counted, so the loss is visible in the row."""
    row = _stage(session, context, before=BEFORE, after=AFTER)
    assert row.diff["ignored_field_count"] == 2


def test_custom_whitelist_is_honoured(session, context) -> None:
    """AC3 boundary: a caller may narrow the whitelist for its own object type."""
    narrow = audit_sdk.FieldPolicy(whitelist=frozenset({"status"}), sensitive=frozenset())
    with audit_sdk.bound_context(context), audit_sdk.session_scope(session), session.begin():
        audit_sdk.record(
            "member.update",
            "member",
            str(uuid.uuid4()),
            "update member",
            before=BEFORE,
            after=AFTER,
            policy=narrow,
        )
    row = session.scalars(select(audit_sdk.AuditOutbox)).one()
    assert [entry["field"] for entry in row.diff["fields"]] == ["status"]


def test_empty_whitelist_is_rejected() -> None:
    """AC3 boundary: a policy that would leak everything is refused up front."""
    with pytest.raises(audit_sdk.AuditWhitelistError):
        audit_sdk.FieldPolicy(whitelist=frozenset(), sensitive=frozenset())


def test_sensitive_field_outside_whitelist_is_rejected() -> None:
    """AC3 boundary: a sensitive field cannot be silently promoted to a value."""
    with pytest.raises(audit_sdk.AuditWhitelistError):
        audit_sdk.FieldPolicy(whitelist=frozenset({"status"}), sensitive=frozenset({"phone"}))


def test_band_on_a_non_sensitive_field_is_rejected() -> None:
    """AC3 boundary: banding is reserved for fields that carry no value."""
    with pytest.raises(audit_sdk.AuditWhitelistError):
        audit_sdk.FieldPolicy(
            whitelist=frozenset({"status", "amount_cents"}),
            sensitive=frozenset({"amount_cents"}),
            bucketed=frozenset({"status"}),
        )


def test_long_values_are_truncated_before_storage(session, context) -> None:
    """AC3 boundary: an oversized value cannot smuggle a payload into the row."""
    long_name = "x" * 400
    row = _stage(session, context, before={"name": "short"}, after={"name": long_name})
    entry = next(item for item in row.diff["fields"] if item["field"] == "name")
    assert entry["after"].endswith("<truncated>")
    assert len(entry["after"]) == audit_sdk.DEFAULT_POLICY.max_value_chars + len("...<truncated>")


def test_nested_values_are_described_by_type_only(session, context) -> None:
    """AC3 boundary: a whitelisted key holding a dict leaks no inner content."""
    policy = audit_sdk.FieldPolicy(
        whitelist=frozenset({"owner"}),
        sensitive=frozenset(),
    )
    summary = policy.summarize({"owner": {"id": "u-1", "phone": "13800000000"}}, None)
    entry = summary["fields"][0]
    assert entry["before"] == "<dict>"
    assert "13800000000" not in json.dumps(summary)


def test_assert_clean_catches_a_leak_the_summary_missed() -> None:
    """AC3 boundary: the re-check works on the serialised text, not on trust.

    The payload here is hand-built to look like a summary that a broken
    implementation could produce, so the guard is proven independently of the
    code path that normally feeds it.
    """
    leaked = {
        "fields": [
            {
                "field": "status",
                "sensitive": False,
                "changed": True,
                "before": "pending",
                "after": "active with 13800000000",
            }
        ],
        "changed_fields": ["status"],
        "ignored_field_count": 0,
    }
    with pytest.raises(audit_sdk.AuditWhitelistError, match="leaks the value"):
        audit_sdk.DEFAULT_POLICY.assert_clean(
            leaked,
            before={"phone": "13800000000"},
            after={"phone": "13800000000"},
        )


def test_assert_clean_rejects_an_out_of_whitelist_key() -> None:
    """AC3 boundary: a stray key in an otherwise valid payload is refused."""
    smuggled = {
        "fields": [{"field": "internal_note", "sensitive": False, "changed": True}],
        "changed_fields": [],
        "ignored_field_count": 0,
    }
    with pytest.raises(audit_sdk.AuditWhitelistError, match="outside the whitelist"):
        audit_sdk.DEFAULT_POLICY.assert_clean(smuggled)
