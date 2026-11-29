"""Whitelist-driven before/after summarisation.

Acceptance criterion 3 says fields outside the whitelist must not reach the
summary, and that sensitive fields record only whether they changed. The rule
enforced here is stronger and simpler: a stored summary never contains a value
of any kind, only field names, a sensitivity flag and a change flag. Both rules
live here so that no caller can opt out by accident.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final

from .errors import AuditWhitelistError

DEFAULT_WHITELIST: Final[tuple[str, ...]] = (
    "name",
    "status",
    "stage",
    "owner",
    "phone",
    "id_card",
    "amount_cents",
)

#: Fields whose entry carries no value at all, only the change flag.
DEFAULT_SENSITIVE: Final[tuple[str, ...]] = ("phone", "id_card", "amount_cents")

#: The only keys an entry may carry.
ENTRY_KEYS: Final[frozenset[str]] = frozenset({"field", "sensitive", "changed", "kind"})

#: Keys that would mean a value had been copied into the summary.
VALUE_KEYS: Final[frozenset[str]] = frozenset({"before", "after", "band", "value"})


def one_line(text: str) -> str:
    """Collapse to a single line so nothing can split a log record."""
    return " ".join(text.split())


def _type_label(*values: Any) -> str:
    """Describe the payload types involved without copying any of their text."""
    labels = sorted({type(value).__name__ for value in values if value is not None})
    return "/".join(labels) if labels else "none"


@dataclass(frozen=True, slots=True)
class FieldPolicy:
    """Which fields may appear in a summary. Values never appear."""

    whitelist: frozenset[str] = field(default_factory=lambda: frozenset(DEFAULT_WHITELIST))
    sensitive: frozenset[str] = field(default_factory=lambda: frozenset(DEFAULT_SENSITIVE))

    def __post_init__(self) -> None:
        if not self.whitelist:
            raise AuditWhitelistError("the field whitelist must not be empty")
        stray = self.sensitive - self.whitelist
        if stray:
            joined = ", ".join(sorted(stray))
            raise AuditWhitelistError(
                f"sensitive fields must also be whitelisted to report a change flag: {joined}"
            )

    def summarize(
        self,
        before: Mapping[str, Any] | None,
        after: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        """Return a deterministic, whitelist-only, value-free description."""
        left = before or {}
        right = after or {}
        seen = sorted(key for key in (set(left) | set(right)) if key in self.whitelist)

        changes: list[dict[str, Any]] = []
        for name in seen:
            old = left.get(name)
            new = right.get(name)
            entry: dict[str, Any] = {
                "field": name,
                "sensitive": name in self.sensitive,
                "changed": old != new,
            }
            if name not in self.sensitive:
                # The type is public information; the value is not, so it is
                # never passed to the stored summary in any form.
                entry["kind"] = _type_label(old, new)
            changes.append(entry)

        ignored = (set(left) | set(right)) - set(seen)
        return {
            "fields": changes,
            "changed_fields": [entry["field"] for entry in changes if entry["changed"]],
            "ignored_field_count": len(ignored),
        }

    def assert_clean(
        self,
        payload: Mapping[str, Any] | str,
        *,
        before: Mapping[str, Any] | None = None,
        after: Mapping[str, Any] | None = None,
    ) -> None:
        """Raise if the stored summary leaks a key, a value or a control character.

        This is a genuine second line of defence, not a restatement of
        summarize(): the payload is rendered back to the exact text that will be
        stored, then that text is checked key by key and value by value. A bug
        that lets an excluded key through, or that copies a value into an entry,
        fails here even when summarize() itself is wrong.
        """
        text = payload if isinstance(payload, str) else dumps(payload)
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise AuditWhitelistError("the audit summary is not valid JSON") from exc
        if not isinstance(parsed, dict):
            raise AuditWhitelistError("the audit summary must be a JSON object")

        for entry in parsed.get("fields", []):
            name = entry.get("field")
            if name not in self.whitelist:
                raise AuditWhitelistError(f"field {name!r} is outside the whitelist")
            copied = VALUE_KEYS & set(entry)
            if copied:
                joined = ", ".join(sorted(copied))
                raise AuditWhitelistError(f"field {name!r} carries a stored value: {joined}")
            surplus = set(entry) - ENTRY_KEYS
            if surplus:
                joined = ", ".join(sorted(surplus))
                raise AuditWhitelistError(f"field {name!r} carries unexpected keys: {joined}")
            if str(entry.get("kind", "")) != one_line(str(entry.get("kind", ""))):
                raise AuditWhitelistError(f"field {name!r} carries a control character")

        for value, origin in self._forbidden_values(before, after):
            if value and value in text:
                raise AuditWhitelistError(f"the summary leaks the value of {origin}")

    def _forbidden_values(
        self,
        before: Mapping[str, Any] | None,
        after: Mapping[str, Any] | None,
    ) -> list[tuple[str, str]]:
        """Collect raw values that must never appear in the stored summary.

        Every scalar is checked, whitelisted or not: since the summary stores no
        value at all, any of them showing up in the text is a leak.
        """
        found: list[tuple[str, str]] = []
        for side, mapping in (("before", before), ("after", after)):
            for key, value in (mapping or {}).items():
                if isinstance(value, (Mapping, list, tuple, set)):
                    continue
                found.append((str(value), f"{side}.{key}"))
        return found


DEFAULT_POLICY: Final[FieldPolicy] = FieldPolicy()


def dumps(payload: Mapping[str, Any]) -> str:
    """Serialise a summary canonically for storage and comparison."""
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
