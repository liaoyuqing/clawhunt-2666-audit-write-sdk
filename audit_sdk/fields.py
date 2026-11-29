"""Whitelist-driven before/after summarisation.

Acceptance criterion 3 says fields outside the whitelist must not reach the
summary, and that sensitive fields record only whether they changed. Both
rules live here so that no caller can opt out by accident.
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

#: Fields whose value never reaches the stored summary, not even truncated.
#: ``amount_cents`` is here on purpose: the exact amount of money is
#: financial data, so only its magnitude band is recorded.
DEFAULT_SENSITIVE: Final[tuple[str, ...]] = ("phone", "id_card", "amount_cents")

#: Sensitive fields that additionally report a coarse magnitude band.
DEFAULT_BUCKETED: Final[tuple[str, ...]] = ("amount_cents",)

TRUNCATION_SUFFIX: Final[str] = "...<truncated>"

#: Inclusive upper bounds (in cents) of the money bands, smallest first.
MONEY_BANDS: Final[tuple[int, ...]] = (0, 10_000, 100_000, 1_000_000)

_BAND_LABELS: Final[tuple[str, ...]] = (
    "zero",
    "under-100",
    "under-1000",
    "under-10000",
)
_TOP_BAND: Final[str] = "10000-and-above"


def money_band(amount_cents: Any) -> str | None:
    """Return a coarse magnitude label for an amount, never the amount itself.

    The band is a fixed public label rather than a hash: an operator reading
    the trail needs to tell a small amount from a large one, while the exact
    figure stays out of the summary entirely.
    """
    if amount_cents is None:
        return None
    if isinstance(amount_cents, bool) or not isinstance(amount_cents, int):
        raise AuditWhitelistError("a banded amount must be an integer number of cents")
    magnitude = abs(amount_cents)
    for bound, label in zip(MONEY_BANDS, _BAND_LABELS, strict=True):
        if magnitude <= bound:
            return label
    return _TOP_BAND


def _coerce_scalar(value: Any, max_chars: int) -> Any:
    """Reduce an arbitrary value to something safe to persist.

    Containers are described by type only: a nested payload can carry the very
    fields the whitelist is meant to exclude, so it is never flattened.
    """
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return round(value, 6)
    if isinstance(value, str):
        if len(value) <= max_chars:
            return value
        return value[:max_chars] + TRUNCATION_SUFFIX
    return "<" + type(value).__name__ + ">"


@dataclass(frozen=True, slots=True)
class FieldPolicy:
    """Which fields may appear in a summary and how much of them may appear."""

    whitelist: frozenset[str] = field(default_factory=lambda: frozenset(DEFAULT_WHITELIST))
    sensitive: frozenset[str] = field(default_factory=lambda: frozenset(DEFAULT_SENSITIVE))
    bucketed: frozenset[str] = frozenset()
    max_value_chars: int = 120

    def __post_init__(self) -> None:
        if not self.whitelist:
            raise AuditWhitelistError("the field whitelist must not be empty")
        stray = self.sensitive - self.whitelist
        if stray:
            joined = ", ".join(sorted(stray))
            raise AuditWhitelistError(
                f"sensitive fields must also be whitelisted to report a change flag: {joined}"
            )
        unbucketed = self.bucketed - self.sensitive
        if unbucketed:
            joined = ", ".join(sorted(unbucketed))
            raise AuditWhitelistError(f"only sensitive fields may carry a band: {joined}")
        if self.max_value_chars < 8:
            raise AuditWhitelistError("max_value_chars must be at least 8")

    def summarize(
        self,
        before: Mapping[str, Any] | None,
        after: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        """Return a deterministic, whitelist-only description of a change.

        The result is JSON-serialisable so it can be stored as JSON and
        compared byte-for-byte by tests.
        """
        left = before or {}
        right = after or {}
        seen: list[str] = []
        for key in sorted(set(left) | set(right)):
            if key not in self.whitelist:
                continue
            if key in left or key in right:
                seen.append(key)

        changes: list[dict[str, Any]] = []
        for name in seen:
            old = left.get(name)
            new = right.get(name)
            changed = old != new
            if name in self.sensitive:
                entry: dict[str, Any] = {"field": name, "sensitive": True, "changed": changed}
                if name in self.bucketed:
                    entry["band"] = {"before": money_band(old), "after": money_band(new)}
                changes.append(entry)
                continue
            changes.append(
                {
                    "field": name,
                    "sensitive": False,
                    "changed": changed,
                    "before": _coerce_scalar(old, self.max_value_chars),
                    "after": _coerce_scalar(new, self.max_value_chars),
                }
            )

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
        """Raise if the stored summary leaks anything it must not.

        This is a genuine second line of defence, not a restatement of
        ``summarize``: the payload is rendered back to the exact text that
        will be stored, then that text is checked key by key and value by
        value. A bug that lets an excluded key through, or that copies a
        sensitive value into an entry, fails here even when ``summarize``
        itself is wrong.
        """
        text = payload if isinstance(payload, str) else dumps(payload)
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise AuditWhitelistError("the audit summary is not valid JSON") from exc
        if not isinstance(parsed, dict):
            raise AuditWhitelistError("the audit summary must be a JSON object")

        allowed_keys = {"field", "sensitive", "changed", "before", "after", "band"}
        for entry in parsed.get("fields", []):
            name = entry.get("field")
            if name not in self.whitelist:
                raise AuditWhitelistError(f"field {name!r} is outside the whitelist")
            surplus = set(entry) - allowed_keys
            if surplus:
                joined = ", ".join(sorted(surplus))
                raise AuditWhitelistError(f"field {name!r} carries unexpected keys: {joined}")
            if name in self.sensitive and ("before" in entry or "after" in entry):
                raise AuditWhitelistError(f"sensitive field {name!r} must not carry values")

        for value, origin in self._forbidden_values(before, after):
            if value and value in text:
                raise AuditWhitelistError(f"the summary leaks the value of {origin}")

    def _forbidden_values(
        self,
        before: Mapping[str, Any] | None,
        after: Mapping[str, Any] | None,
    ) -> list[tuple[str, str]]:
        """Collect raw values that must never appear in the stored summary.

        Only scalar values are checked; a container is described by its type
        in the summary, so its text never has a chance to appear.
        """
        found: list[tuple[str, str]] = []
        for side, mapping in (("before", before), ("after", after)):
            for key, value in (mapping or {}).items():
                if isinstance(value, (Mapping, list, tuple, set)):
                    continue
                if key not in self.whitelist or key in self.sensitive:
                    found.append((str(value), f"{side}.{key}"))
        return found


DEFAULT_POLICY: Final[FieldPolicy] = FieldPolicy(bucketed=frozenset(DEFAULT_BUCKETED))


def dumps(payload: Mapping[str, Any]) -> str:
    """Serialise a summary canonically for storage and comparison."""
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
