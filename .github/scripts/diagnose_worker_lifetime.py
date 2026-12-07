"""Repeat only the synthetic Linux containment lifetime tests."""
import collections
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path


TESTS = {
    "hook": "sudden_launcher_exit_kills_the_contained_hook_child",
    "mcp": "sudden_launcher_exit_kills_the_contained_mcp_child",
}
ATTEMPTS = 200
SIGSYS = re.compile(r"(?:signal=Some\(31\)|signal: 31\b|\bSIGSYS\b)")


def executable(path):
    reports = [json.loads(line) for line in Path(path).read_text().splitlines()]
    binaries = {
        row["executable"]
        for row in reports
        if row.get("reason") == "compiler-artifact"
        and row.get("target", {}).get("name") == "mcp_linux"
        and row.get("executable")
    }
    (binary,) = binaries
    return binary


def observation(binary, test, env):
    try:
        job = subprocess.run(
            [binary, "--exact", test, "--nocapture"],
            env=env, capture_output=True, text=True, timeout=12, check=False,
        )
    except subprocess.TimeoutExpired:
        return "timeout", "The test exceeded its 12-second deadline."
    report = job.stdout + job.stderr
    if job.returncode == 0:
        if "1 passed;" not in report or "running 1 test" not in report:
            return "invalid_harness", report
        return "passed", ""
    if SIGSYS.search(report):
        return "sigsys", report
    if "code=Some(0) signal=None" in report and "premature worker exit" in report:
        return "premature_exit_0", report
    return "other_failure", report


def main():
    binary = executable(sys.argv[1])
    invalid = False
    for mode in ("original_pipe", "parent_owns_pipe"):
        env = {**os.environ, "IRMIND_TEST_LEGACY_WORKER_STDIN": str(int(mode == "original_pipe"))}
        for role, name in TESTS.items():
            counts = collections.Counter()
            seconds = time.monotonic()
            for _ in range(ATTEMPTS):
                outcome, report = observation(binary, name, env)
                counts[outcome] += 1
                if report and counts[outcome] == 1:
                    print(f"First {mode} / {role} / {outcome}:\n{report[:6000]}", flush=True)
                if counts["timeout"] >= 2 or counts["invalid_harness"]:
                    break
            print(json.dumps({
                "mode": mode, "role": role, "attempts": sum(counts.values()),
                "seconds": round(time.monotonic() - seconds, 3), "outcomes": counts,
            }), flush=True)
            if mode == "parent_owns_pipe":
                invalid |= counts["passed"] != ATTEMPTS
            else:
                invalid |= sum(counts.values()) != ATTEMPTS or any(
                    label not in ("passed", "premature_exit_0") for label in counts
                )
    return int(invalid)


if __name__ == "__main__":
    raise SystemExit(main())
