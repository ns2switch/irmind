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
    env = {**os.environ, "IRMIND_TEST_LEGACY_WORKER_STDIN": "1",
           "IRMIND_TEST_OBSERVE_EARLY_EXIT": "1"}
    for role, name in TESTS.items():
        seconds = time.monotonic()
        outcome, report = observation(binary, name, env)
        reached_pidfd_esrch = "opening worker pidfd: No such process" in report
        print(report[:6000], flush=True)
        print(json.dumps({
            "role": role, "outcome": outcome, "pidfd_esrch": reached_pidfd_esrch,
            "seconds": round(time.monotonic() - seconds, 3),
        }), flush=True)
        invalid |= outcome != "premature_exit_0" or not reached_pidfd_esrch
    return int(invalid)


if __name__ == "__main__":
    raise SystemExit(main())
