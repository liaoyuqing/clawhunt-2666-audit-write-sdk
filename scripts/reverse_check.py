"""Reverse control: break one guarantee on a copy and prove the suite goes red.

A green suite only says the code ran. To show the three acceptance criteria are
actually enforced, this script copies the project three times, injects one
realistic defect into each copy, runs the matching test file, and requires a
non-zero exit code with the expected failing test named in the output.

Each run writes ``docs/checks/reverse-<ac>.log`` and the script exits 0 only
when every mutation was detected.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
#: Any absolute drive path belongs to the build machine, not to the delivery.
ABSOLUTE_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s<>|\"]+")

IGNORE = shutil.ignore_patterns(
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "clean",
    "*.pyc",
)


@dataclass(frozen=True)
class Mutation:
    """One deliberate defect plus the test that must catch it."""

    key: str
    target: str
    original: str
    broken: str
    test_path: str
    expected_failure: str
    description: str


MUTATIONS: tuple[Mutation, ...] = (
    Mutation(
        key="ac1-commit-inside-sdk",
        target="audit_sdk/recorder.py",
        original="    target.add(row)\n    return row\n",
        broken=(
            "    target.add(row)\n"
            "    target.commit()  # reverse control: commit inside the SDK\n"
            "    return row\n"
        ),
        test_path="tests/test_ac1_rollback.py",
        expected_failure="test_business_rollback_leaves_zero_audit_rows",
        description="the SDK commits by itself, so a business rollback cannot take the row back",
    ),
    Mutation(
        key="ac2-plaintext-ip",
        target="audit_sdk/digest.py",
        original=(
            '    payload = f"{salt}:{normalized}".encode()\n'
            "    return hashlib.sha256(payload).hexdigest()\n"
        ),
        broken="    return normalized  # reverse control: store the address verbatim\n",
        test_path="tests/test_ac2_ip_digest.py",
        expected_failure="test_no_column_anywhere_holds_the_plaintext_ip",
        description="the digest helper returns the readable address instead of a hash",
    ),
    Mutation(
        key="ac3-no-whitelist",
        target="audit_sdk/fields.py",
        original=(
            "        seen = sorted(key for key in (set(left) | set(right)) if key in self.whitelist)\n"
        ),
        broken="        seen = sorted(set(left) | set(right))  # reverse control: whitelist ignored\n",
        test_path="tests/test_ac3_whitelist.py",
        expected_failure="test_non_whitelisted_fields_never_reach_the_summary",
        description="every field reaches the summary, including the excluded ones",
    ),
    Mutation(
        key="ac3-sensitive-value-leak",
        target="audit_sdk/fields.py",
        original=(
            "            entry: dict[str, Any] = {\n"
            '                "field": name,\n'
            '                "sensitive": name in self.sensitive,\n'
            '                "changed": old != new,\n'
            "            }\n"
        ),
        broken=(
            "            entry: dict[str, Any] = {\n"
            '                "field": name,\n'
            '                "sensitive": name in self.sensitive,\n'
            '                "changed": old != new,\n'
            '                "before": old,\n'
            '                "after": new,\n'
            "            }\n"
        ),
        test_path="tests/test_ac3_whitelist.py",
        expected_failure="test_sensitive_fields_record_only_the_change_flag",
        description="sensitive values are copied straight into the row and the re-check catches it",
    ),
    Mutation(
        key="ac3-guard-removed",
        target="audit_sdk/fields.py",
        original=(
            "        for value, origin in self._forbidden_values(before, after):\n"
            "            if value and value in text:\n"
            '                raise AuditWhitelistError(f"the summary leaks the value of {origin}")\n'
        ),
        broken="        # reverse control: the leak check is disabled\n",
        test_path="tests/test_ac3_whitelist.py",
        expected_failure="test_assert_clean_catches_a_smuggled_value_in_an_allowed_key",
        description="the second line of defence is gone, so a hand-built leaky payload passes",
    ),
)


def _scrub(text: str) -> str:
    """Strip machine-specific paths so the log can be published as it is."""
    text = text.replace(str(PROJECT_ROOT) + os.sep, "").replace(str(PROJECT_ROOT), ".")
    text = text.replace(sys.executable, "python").replace(sys.base_prefix, "<python-root>")
    return ABSOLUTE_PATH_RE.sub("<path>", text)


def _copy_project(destination: Path) -> None:
    shutil.copytree(PROJECT_ROOT, destination, ignore=IGNORE)


def _apply(destination: Path, mutation: Mutation) -> None:
    path = destination / mutation.target
    source = path.read_text(encoding="utf-8")
    if mutation.original not in source:
        raise SystemExit(f"{mutation.key}: anchor not found in {mutation.target}")
    path.write_text(source.replace(mutation.original, mutation.broken, 1), encoding="utf-8")


def _run(destination: Path, mutation: Mutation, dsn: str, salt: str) -> tuple[int, str]:
    """Run the guard test of one mutation in the patched copy.

    An empty DSN means the offline SQLite path, so the reverse control runs
    on a machine with no database server just like the main suite.
    """
    env = dict(os.environ)
    if dsn:
        env["AUDIT_TEST_DSN"] = dsn
    else:
        env.pop("AUDIT_TEST_DSN", None)
    env["AUDIT_IP_SALT"] = salt
    env["PYTHONPATH"] = str(destination)
    completed = subprocess.run(
        [sys.executable, "-m", "pytest", mutation.test_path, "-q", "-p", "no:cacheprovider"],
        cwd=destination,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return completed.returncode, completed.stdout + completed.stderr


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dsn", default=os.environ.get("AUDIT_TEST_DSN"))
    parser.add_argument("--salt", default=os.environ.get("AUDIT_IP_SALT"))
    parser.add_argument("--out", default=str(PROJECT_ROOT / "docs" / "checks"))
    args = parser.parse_args()
    if not args.salt:
        print("AUDIT_IP_SALT must be set", file=sys.stderr)
        return 2

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    all_detected = True
    for index, mutation in enumerate(MUTATIONS, start=1):
        workdir = Path(tempfile.mkdtemp(prefix=f"reverse-{mutation.key}-"))
        staged = workdir / "project"
        try:
            _copy_project(staged)
            _apply(staged, mutation)
            code, output = _run(staged, mutation, args.dsn or "", args.salt)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

        detected = code != 0 and mutation.expected_failure in output
        all_detected = all_detected and detected
        header = [
            f"reverse control {index}/{len(MUTATIONS)}: {mutation.key}",
            f"defect: {mutation.description}",
            f"file: {mutation.target}",
            f"test: {mutation.test_path}::{mutation.expected_failure}",
            "expected: non-zero exit with that test failing",
            f"observed: exit={code} expected_test_named={mutation.expected_failure in output}",
            f"verdict: {'DETECTED' if detected else 'NOT DETECTED'}",
            "",
            "--- captured output ---",
        ]
        log_path = out_dir / f"reverse-{mutation.key}.log"
        log_path.write_text(_scrub("\n".join(header + [output])), encoding="utf-8")
        print(f"{mutation.key}: exit={code} detected={detected} log={log_path.name}")

    print(f"all defects detected: {all_detected}")
    return 0 if all_detected else 1


if __name__ == "__main__":
    raise SystemExit(main())
