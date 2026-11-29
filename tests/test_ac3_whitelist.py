"""AC3: only whitelisted fields reach the summary, and no value ever does."""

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

#: Every value that appears in either side and must never be stored.
FORBIDDEN = (
    "13800000000",
    "13900000000",
    "11010519491231002X",
    "125000",
    "130000",
    "Demo Member A",
    "pending",
    "active",
    "lead",
    "member",
    "user:alice",
    "user:bob",
    "negotiation notes, do not expose",
    "changed note, still private",
    "opaque-value",
    "another-opaque-value",
)


def _stage(session, context, *, before=None, after=None, policy=None):
    with audit_sdk.bound_context(context), audit_sdk.session_scope(session), session.begin():
        audit_sdk.record(
            "member.update",
            "member",
            str(uuid.uuid4()),
            "update member",
            before=before,
            after=after,
            policy=policy or audit_sdk.DEFAULT_POLICY,
        )
    return session.scalars(select(audit_sdk.AuditOutbox)).one()


def test_non_whitelisted_fields_never_reach_the_summary(session, context) -> None:
    """AC3: the two excluded keys must not appear by name or by value."""
    row = _stage(session, context, before=BEFORE, after=AFTER)
    serialised = json.dumps(row.diff, ensure_ascii=False)
    assert "internal_note" not in serialised
    assert "raw_payload" not in serialised
    assert "negotiation" not in serialised
    assert "opaque-value" not in serialised


def test_no_value_of_any_kind_is_stored(session, context) -> None:
    """AC3: stronger than the criterion - the whole summary carries no values."""
    row = _stage(session, context, before=BEFORE, after=AFTER)
    serialised = json.dumps(row.diff, ensure_ascii=False)
    leaked = [value for value in FORBIDDEN if value in serialised]
    assert leaked == [], f"values reached the summary: {leaked}"


def test_every_entry_is_a_flag_triple(session, context) -> None:
    """AC3: an entry carries a field name, a sensitivity flag and a change flag."""
    row = _stage(session, context, before=BEFORE, after=AFTER)
    for entry in row.diff["fields"]:
        assert set(entry) <= {"field", "sensitive", "changed", "kind"}
        assert "before" not in entry and "after" not in entry and "band" not in entry
        assert entry["field"] in audit_sdk.DEFAULT_WHITELIST
        if entry["sensitive"]:
            assert set(entry) == {"field", "sensitive", "changed"}


def test_sensitive_fields_record_only_the_change_flag(session, context) -> None:
    """AC3: a phone number, an id card and an amount report changed, never a value."""
    row = _stage(session, context, before=BEFORE, after=AFTER)
    entries = {entry["field"]: entry for entry in row.diff["fields"]}
    for name in ("phone", "id_card", "amount_cents"):
        assert set(entries[name]) == {"field", "sensitive", "changed"}
        assert entries[name]["sensitive"] is True
    assert entries["phone"]["changed"] is True
    assert entries["amount_cents"]["changed"] is True
    assert entries["id_card"]["changed"] is False


def test_ordinary_fields_report_a_change_without_their_text(session, context) -> None:
    """AC3: a whitelisted ordinary field reports changed and a type, not content."""
    row = _stage(session, context, before=BEFORE, after=AFTER)
    entry = next(item for item in row.diff["fields"] if item["field"] == "status")
    assert entry == {"field": "status", "sensitive": False, "changed": True, "kind": "str"}
    assert row.diff["changed_fields"] == [
        "amount_cents",
        "owner",
        "phone",
        "stage",
        "status",
    ]


def test_ignored_field_count_is_reported(session, context) -> None:
    """AC3 boundary: dropped fields are counted, so the loss is visible in the row."""
    row = _stage(session, context, before=BEFORE, after=AFTER)
    assert row.diff["ignored_field_count"] == 2


def test_custom_whitelist_is_honoured(session, context) -> None:
    """AC3 boundary: a caller may narrow the whitelist for its own object type."""
    narrow = audit_sdk.FieldPolicy(whitelist=frozenset({"status"}), sensitive=frozenset())
    row = _stage(session, context, before=BEFORE, after=AFTER, policy=narrow)
    assert [entry["field"] for entry in row.diff["fields"]] == ["status"]
    assert "pending" not in json.dumps(row.diff)


def test_empty_whitelist_is_rejected() -> None:
    """AC3 boundary: a policy that would leak everything is refused up front."""
    with pytest.raises(audit_sdk.AuditWhitelistError):
        audit_sdk.FieldPolicy(whitelist=frozenset(), sensitive=frozenset())


def test_sensitive_field_outside_whitelist_is_rejected() -> None:
    """AC3 boundary: a sensitive field cannot be silently promoted to a value."""
    with pytest.raises(audit_sdk.AuditWhitelistError):
        audit_sdk.FieldPolicy(whitelist=frozenset({"status"}), sensitive=frozenset({"phone"}))


def test_nested_values_are_described_by_type_only(session, context) -> None:
    """AC3 boundary: a whitelisted key holding a dict leaks no inner content."""
    policy = audit_sdk.FieldPolicy(whitelist=frozenset({"owner"}), sensitive=frozenset())
    summary = policy.summarize({"owner": {"id": "u-1", "phone": "13800000000"}}, None)
    assert summary["fields"][0]["kind"] == "dict"
    assert "13800000000" not in json.dumps(summary)
    policy.assert_clean(summary)


def test_assert_clean_catches_a_leak_the_summary_missed() -> None:
    """AC3 boundary: the re-check works on the serialised text, not on trust."""
    leaked = {
        "fields": [{"field": "status", "sensitive": False, "changed": True,
                    "before": "pending", "after": "active with 13800000000"}],
        "changed_fields": ["status"],
        "ignored_field_count": 0,
    }
    with pytest.raises(audit_sdk.AuditWhitelistError, match="stored value"):
        audit_sdk.DEFAULT_POLICY.assert_clean(
            leaked,
            before={"phone": "13800000000"},
            after={"phone": "13800000000"},
        )


def test_assert_clean_catches_a_smuggled_value_in_an_allowed_key() -> None:
    """AC3 boundary: a value pasted into an allowed key is still caught."""
    smuggled = {
        "fields": [{"field": "status", "sensitive": False, "changed": True,
                    "kind": "str 13800000000"}],
        "changed_fields": [],
        "ignored_field_count": 0,
    }
    with pytest.raises(audit_sdk.AuditWhitelistError, match="leaks the value"):
        audit_sdk.DEFAULT_POLICY.assert_clean(
            smuggled,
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


def test_assert_clean_rejects_a_control_character_in_a_stored_label() -> None:
    """AC3 boundary: a control character cannot ride along in a stored label."""
    forged = {
        "fields": [{"field": "status", "sensitive": False, "changed": True,
                    "kind": "str\nInjected: true"}],
        "changed_fields": [],
        "ignored_field_count": 0,
    }
    with pytest.raises(audit_sdk.AuditWhitelistError, match="control character"):
        audit_sdk.DEFAULT_POLICY.assert_clean(forged)
