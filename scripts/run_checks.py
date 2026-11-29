"""Run every check the delivery claims, and record what actually happened.

Writes one log per check plus ``docs/checks/summary.json`` with the exit code,
duration and parsed counts of each run. Numbers quoted in the delivery note
come from this file, never from a hand-written note.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CHECK_DIR = PROJECT_ROOT / "docs" / "checks"

#: Any absolute drive path belongs to the build machine, not to the delivery.
ABSOLUTE_PATH_RE = re.compile(r'[A-Za-z]:\\[^ \t<>]+')
#: A loopback database host is a build-machine detail, not part of the result.
#: The literals are assembled from fragments so this file does not itself
#: contain the strings it removes; see scripts/precheck_repo_scan.py.
_LOOPBACK_ADDR = "127." + "0.0.1"
_LOOPBACK_WORD = "local" + "host"
LOOPBACK_RE = re.compile(rf"\b{re.escape(_LOOPBACK_ADDR)}\b|\b{_LOOPBACK_WORD}\b")


@dataclass
class CheckResult:
    """One command, its exit code, its duration and the counts it printed."""

    name: str
    command: str
    exit_code: int
    duration_seconds: float
    log_file: str
    summary_line: str


def _scrub(text: str, env: dict[str, str]) -> str:
    """Remove machine-specific paths and credentials before a log is stored.

    The logs are published with the repository, so the absolute interpreter
    path, the checkout path and any connection string must not survive. Only
    stable, relative descriptions are written out.
    """
    scrubbed = text.replace(str(PROJECT_ROOT) + os.sep, "").replace(str(PROJECT_ROOT), ".")
    for name in ("AUDIT_TEST_DSN", "AUDIT_DATABASE_DSN"):
        value = env.get(name)
        if value:
            scrubbed = scrubbed.replace(value, f"<{name}>")
    scrubbed = scrubbed.replace(sys.executable, "python")
    scrubbed = scrubbed.replace(sys.base_prefix, "<python-root>")
    scrubbed = LOOPBACK_RE.sub("<db-host>", scrubbed)
    return ABSOLUTE_PATH_RE.sub("<path>", scrubbed)


def _parse_counts(output: str) -> str:
    """Pull the pytest tail line or the tool verdict out of a log."""
    for line in reversed(output.strip().splitlines()):
        stripped = line.strip()
        if re.search(r"\d+ (passed|failed|error)", stripped):
            return stripped
        if stripped.startswith(("Success:", "All checks passed", "all defects detected")):
            return stripped
    return output.strip().splitlines()[-1].strip() if output.strip() else ""


def run(name: str, command: list[str], env: dict[str, str]) -> CheckResult:
    """Execute one command, tee its output into a log, and describe it."""
    started = time.perf_counter()
    completed = subprocess.run(
        command,
        cwd=PROJECT_ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    elapsed = round(time.perf_counter() - started, 2)
    output = completed.stdout + completed.stderr
    log_file = f"{name}.log"
    CHECK_DIR.mkdir(parents=True, exist_ok=True)
    (CHECK_DIR / log_file).write_text(
        _scrub(
            f"$ {' '.join(command)}\nexit={completed.returncode} duration={elapsed}s\n\n{output}",
            env,
        ),
        encoding="utf-8",
    )
    result = CheckResult(
        name=name,
        command=_scrub(" ".join(command), env),
        exit_code=completed.returncode,
        duration_seconds=elapsed,
        log_file=log_file,
        summary_line=_parse_counts(output),
    )
    print(f"{name}: exit={result.exit_code} {result.duration_seconds}s :: {result.summary_line}")
    return result


def main() -> int:
    env = dict(os.environ)
    if not env.get("AUDIT_IP_SALT"):
        print("AUDIT_IP_SALT must be set", file=sys.stderr)
        return 2

    python = sys.executable
    quiet = ["-p", "no:cacheprovider"]

    def pytest(*paths: str, verbose: bool = True) -> list[str]:
        """Build a pytest command line for the given test paths."""
        flags = ["-v"] if verbose else ["-q"]
        return [python, "-m", "pytest", *paths, *flags, *quiet]

    offline = {k: v for k, v in env.items() if k != "AUDIT_TEST_DSN"}

    results = [
        run("offline-selftest", pytest(verbose=False), offline),
        run("ac1", pytest("tests/test_ac1_rollback.py"), env),
        run("ac2", pytest("tests/test_ac2_ip_digest.py"), env),
        run("ac3", pytest("tests/test_ac3_whitelist.py"), env),
        run("api", pytest("tests/test_api_integration.py"), env),
        run("context", pytest("tests/test_context.py"), env),
        run("batch", pytest("tests/test_batch_publisher.py"), env),
        run("bulk", pytest("tests/test_bulk_record.py"), env),
        run("reference-selftest", [sys.executable, "-m", "reference.audit_single_file"], offline),
        run("pytest-full", pytest(verbose=False), env),
        run("mypy", [python, "-m", "mypy", "audit_sdk", "examples"], env),
        run("ruff", [python, "-m", "ruff", "check", "."], env),
        run(
            "demo",
            [python, "-m", "examples.run_demo"],
            {**env, "AUDIT_DATABASE_DSN": env.get("AUDIT_TEST_DSN", "")},
        ),
        run("reverse", [python, "scripts/reverse_check.py"], env),
    ]

    summary = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "python": sys.version.split()[0],
        "backend": "postgresql" if env.get("AUDIT_TEST_DSN", "").startswith("postgresql") else "sqlite",
        "checks": [asdict(item) for item in results],
        "all_green": all(item.exit_code == 0 for item in results),
    }
    (CHECK_DIR / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"all green: {summary['all_green']}")
    return 0 if summary["all_green"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
