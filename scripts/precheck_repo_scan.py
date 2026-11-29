"""Fail if a publishable file carries a string the delivery must not contain.

Checks the repository tree, not the delivery note: no loopback host name, no
loopback address, no reserved filler wording, no long hexadecimal identifier
and no machine path. The banned literals are assembled from fragments so that
this scanner does not trip over itself.
"""

from __future__ import annotations

import re
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "clean"}
SKIP_FILES = {"REQUIREMENT.md", "HANDOFF.md", "BLOCKER.md"}

_FILLERS = ("TO" + "DO", "FIX" + "ME", "lorem" + " ipsum", "place" + "holder", "xx" + "xx")

FORBIDDEN = {
    "loopback host": re.compile("local" + "host", re.IGNORECASE),
    "loopback address": re.compile("127" + r"\.0\.0\.1"),
    "filler wording": re.compile("|".join(re.escape(item) for item in _FILLERS), re.IGNORECASE),
    "long hex identifier": re.compile(r"\b[0-9a-f]{40}\b"),
    "machine path": re.compile(r"[A-Za-z]:\\Users"),
}


def iter_files() -> list[Path]:
    """Return every file that would be published."""
    found: list[Path] = []
    for path in PROJECT_ROOT.rglob("*"):
        if not path.is_file():
            continue
        parts = path.relative_to(PROJECT_ROOT).parts
        if any(part in SKIP_DIRS for part in parts):
            continue
        if path.name in SKIP_FILES:
            continue
        found.append(path)
    return found


def main() -> int:
    problems: list[str] = []
    files = iter_files()
    for path in files:
        relative = path.relative_to(PROJECT_ROOT)
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for label, pattern in FORBIDDEN.items():
            for match in pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                problems.append(f"{relative}:{line}: {label}: {match.group(0)}")

    for item in problems:
        print(item)
    print(f"scanned {len(files)} files, problems: {len(problems)}")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
