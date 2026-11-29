"""Render the measured-numbers table in docs/DELIVERY.md from summary.json.

The delivery note must quote numbers that were actually produced. Running this
after ``scripts/run_checks.py`` rewrites the table between the markers with the
exit code, duration and result line recorded for each check.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SUMMARY = PROJECT_ROOT / "docs" / "checks" / "summary.json"
DELIVERY = PROJECT_ROOT / "docs" / "DELIVERY.md"
BEGIN = "<!-- BEGIN NUMBERS -->"
END = "<!-- END NUMBERS -->"


def _row(check: dict[str, object]) -> str:
    name = check["name"]
    exit_code = check["exit_code"]
    duration = check["duration_seconds"]
    summary = str(check["summary_line"]).replace("|", "/").strip()
    if "============" in summary:
        summary = summary.replace("=", "").strip()
    return f"| {name} | {exit_code} | {duration} | {summary} |"


def main() -> int:
    if not SUMMARY.exists():
        print("run scripts/run_checks.py first", file=sys.stderr)
        return 2
    payload = json.loads(SUMMARY.read_text(encoding="utf-8"))
    rows = [
        "| Check | Exit | Duration (s) | Result line |",
        "| --- | --- | --- | --- |",
    ]
    rows.extend(_row(check) for check in payload["checks"])
    rows.append("")
    rows.append(f"Recorded at {payload['generated_at']} on Python {payload['python']}.")
    rows.append(f"All checks green: {payload['all_green']}.")

    note = DELIVERY.read_text(encoding="utf-8")
    start = note.index(BEGIN) + len(BEGIN)
    end = note.index(END)
    updated = note[:start] + "\n" + "\n".join(rows) + "\n" + note[end:]
    DELIVERY.write_text(updated, encoding="utf-8")
    print(f"rendered {len(payload['checks'])} rows into {DELIVERY.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
