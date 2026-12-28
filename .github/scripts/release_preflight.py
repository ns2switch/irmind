"""Check the exact protected PR range and the intended release build inputs."""

import argparse
from datetime import date, datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

from check_release_binary_versions import check_staged
from release_build_environment import compare_native_hosts
from release_version import release_kind

SHA = re.compile(r"[0-9a-f]{40}")
REPO = re.compile(r"[\w.-]+/[\w.-]+")
AUDIT_IGNORES = {
    "RUSTSEC-2026-0370": "zvariant",
    "RUSTSEC-2026-0371": "zbus_names",
    "RUSTSEC-2026-0372": "zvariant_derive",
    "RUSTSEC-2026-0724": "zbus",
}
AUDIT_IGNORES_EXPIRE = date(2027, 1, 24)
MANIFEST_DIRS = (Path("."), Path("helpers/evtx"), Path("fuzz"), Path("helpers/evtx/fuzz"))
RELEASE_TARGETS = {
    "linux-x86_64", "linux-aarch64", "macos-x86_64", "macos-aarch64", "windows-x86_64",
}


def run(*command, env=None):
    completed = subprocess.run(command, env=env, text=True, capture_output=True)
    if completed.returncode:
        # Keep the error actionable without echoing environment variables.
        raise RuntimeError(completed.stderr.strip() or completed.stdout.strip() or "Command failed")
    return completed.stdout.strip()


def api(path, paginate=False):
    output = run("gh", "api", *("--paginate",) if paginate else (), path)
    if not paginate:
        return json.loads(output)
    pages = []
    decoder = json.JSONDecoder()
    while output:
        page, end = decoder.raw_decode(output)
        pages.append(page)
        output = output[end:].lstrip()
    require(bool(pages), "GitHub returned no pages")
    return pages


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def matches_pr(data, number, base, head):
    return (
        data["number"] == number and data["base"]["sha"] == base
        and data["base"]["ref"] == "main" and data["head"]["sha"] == head
    )


SHIPPING_MANIFESTS = {
    "irmind": Path("crates/bin/Cargo.toml"),
    "irmind-tui": Path("crates/tui/Cargo.toml"),
    "irmind-evtx": Path("helpers/evtx/Cargo.toml"),
}
SHIPPING_LOCKS = {
    Path("Cargo.lock"): {"irmind", "irmind-tui"},
    Path("helpers/evtx/Cargo.lock"): {"irmind-evtx"},
    Path("helpers/evtx/fuzz/Cargo.lock"): {"irmind-evtx"},
}


def check_release_source_version(tag, root=Path(".")):
    release_kind(tag)
    expected = tag.removeprefix("v")
    for package, manifest in SHIPPING_MANIFESTS.items():
        fields = tomllib.loads((root / manifest).read_text(encoding="utf-8"))["package"]
        require(fields["name"] == package and fields["version"] == expected,
                f"{manifest}: {package} must declare {expected}, found {fields['version']}")
    for lock, names in SHIPPING_LOCKS.items():
        records = tomllib.loads((root / lock).read_text(encoding="utf-8"))["package"]
        for name in sorted(names):
            local = [record["version"] for record in records
                     if record["name"] == name and "source" not in record]
            require(local == [expected],
                    f"{lock}: expected local {name} {expected}, found {local}")


def compare_environments(rehearsal, intended, head):
    require(rehearsal.get("source_commit") == head and intended.get("source_commit") == head,
            "Both build environment records must refer to the exact candidate SHA")
    for record in (rehearsal, intended):
        require(isinstance(record.get("targets"), dict) and record["targets"].keys() == RELEASE_TARGETS,
                "Build environment record must cover all five release targets")
    compare_native_hosts(rehearsal, intended, strict_native=True)
    require({k: v for k, v in rehearsal.items() if k != "targets"}
            == {k: v for k, v in intended.items() if k != "targets"},
            "Build environment records differ outside the target entries")


def check_exact_pr(repo, number, base, head):
    pr = api(f"repos/{repo}/pulls/{number}")
    require(pr["state"] == "open" and matches_pr(pr, number, base, head),
            "GitHub PR does not match the requested open main-to-candidate range")
    main = api(f"repos/{repo}/git/ref/heads/main")["object"]["sha"]
    require(main == base, "main has advanced. Obtain a fresh PR event for the new base.")


def find_check(repo, head, name, app):
    pages = api(f"repos/{repo}/commits/{head}/check-runs?check_name={name}&filter=latest&per_page=100",
                paginate=True)
    checks = [
        check for page in pages for check in page["check_runs"]
        if check["name"] == name and check["app"]["slug"] == app and check["head_sha"] == head
    ]
    require(len(checks) == 1, f"Expected exactly one current {name} check from {app} on {head}")
    check = checks[0]
    require(check["status"] == "completed" and check["conclusion"] == "success",
            f"{name} has not passed on {head}")
    return check


def check_matrix(repo, number, base, head):
    check = find_check(repo, head, "ci-matrix-gate", "github-actions")
    job = re.fullmatch(rf"https://github\.com/{re.escape(repo)}/actions/runs/(\d+)/job/\d+",
                       check.get("details_url") or "")
    require(job is not None, "ci-matrix-gate does not point to a repository Actions run")
    matrix = api(f"repos/{repo}/actions/runs/{job[1]}")
    require(matrix["event"] == "pull_request" and matrix["head_sha"] == head
            and matrix["path"] == ".github/workflows/ci.yml"
            and any(matches_pr(pr, number, base, head) for pr in matrix["pull_requests"]),
            "ci-matrix-gate was not run for the exact base and head. A re-run reuses the old event.")


def check_codeql(repo, number, head):
    find_check(repo, head, "CodeQL", "github-advanced-security")
    try:
        pages = api(f"repos/{repo}/code-scanning/alerts?pr={number}&state=open&tool_name=CodeQL&per_page=100", paginate=True)
    except RuntimeError as error:
        raise RuntimeError(f"Code Scanning alert list unavailable: {error}") from error
    open_alerts = [
        str(alert["number"]) for page in pages for alert in page
        if alert["rule"].get("security_severity_level") in {"high", "critical"}
    ]
    require(not open_alerts, "Open high or critical CodeQL alerts: " + ", ".join(open_alerts))


def check_dco(base, head):
    print(run(sys.executable, ".github/scripts/check_dco.py",
              env=os.environ | {"BASE_SHA": base, "HEAD_SHA": head}))


def check_audit_exceptions(directories, today=None):
    today = today if today is not None else datetime.now(timezone.utc).date()
    require(today <= AUDIT_IGNORES_EXPIRE,
            f"RustSec exceptions expired after {AUDIT_IGNORES_EXPIRE.isoformat()}")
    ignored_crates = set(AUDIT_IGNORES.values())
    for directory in directories:
        manifest = directory / "Cargo.toml"
        tree = run("cargo", "tree", "--manifest-path", str(manifest), "--locked",
                   "--workspace", "--all-features", "--target", "all",
                   "--edges", "normal,build,dev", "--prefix", "none", "--format", "{p}")
        packages = {line.split()[0] for line in tree.splitlines() if line.strip()}
        require(packages, f"No packages in the resolved Cargo graph for {manifest}")
        active = sorted(packages & ignored_crates)
        require(not active, f"RustSec exceptions are invalid for {manifest}: "
                + ", ".join(active) + " in the resolved Cargo graph")


def audit_lockfile(directory):
    flags = [arg for advisory in AUDIT_IGNORES for arg in ("--ignore", advisory)]
    run("cargo", "audit", "--file", str(directory / "Cargo.lock"), *flags)


def check_dependencies():
    check_audit_exceptions(MANIFEST_DIRS)
    for directory in MANIFEST_DIRS:
        run("cargo", "deny", "--manifest-path", str(directory / "Cargo.toml"),
            "--config", "deny.toml", "check", "--hide-inclusion-graph")
        audit_lockfile(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    if sys.argv[1:2] == ["--scheduled-audit"]:
        parser.add_argument("--scheduled-audit", action="store_true")
        parser.parse_args()
        try:
            check_audit_exceptions(MANIFEST_DIRS)
            audit_lockfile(Path("."))
        except (RuntimeError, OSError) as error:
            parser.exit(1, f"FAIL scheduled RustSec audit: {error}\n")
        print("OK scheduled RustSec audit")
        return 0
    if sys.argv[1:2] == ["--check-source-tag"]:
        parser.add_argument("--check-source-tag", required=True)
        args = parser.parse_args()
        try:
            check_release_source_version(args.check_source_tag)
        except (RuntimeError, ValueError, OSError, KeyError) as error:
            parser.exit(1, f"FAIL source package version: {error}\n")
        print(f"OK source package version {args.check_source_tag}")
        return 0
    parser.add_argument("--repo", required=True)
    parser.add_argument("--pr", required=True, type=int)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--before-rehearsal", action="store_true")
    parser.add_argument("--rehearsal-environment", type=Path)
    parser.add_argument("--intended-environment", type=Path)
    parser.add_argument("--platform-artifacts", type=Path)
    parser.add_argument("--verified-release", type=Path)
    args = parser.parse_args()
    if not (SHA.fullmatch(args.base) and SHA.fullmatch(args.head)
            and REPO.fullmatch(args.repo) and args.pr > 0):
        parser.error("Use a repository owner/name, a positive PR number and full commit SHAs")

    rehearsal_inputs = (args.rehearsal_environment, args.intended_environment,
                        args.platform_artifacts, args.verified_release)
    if args.before_rehearsal:
        if any(rehearsal_inputs):
            parser.error("--before-rehearsal does not take rehearsal artifacts")
    elif not all(rehearsal_inputs):
        parser.error("Provide the two environment records, platform artifacts and verified release")

    try:
        require(run("git", "rev-parse", "HEAD") == args.head, "Check out the exact candidate")
        require(not run("git", "status", "--porcelain", "--untracked-files=no"),
                "Tracked files differ from the candidate")
        run("git", "merge-base", "--is-ancestor", args.base, args.head)
        check_exact_pr(args.repo, args.pr, args.base, args.head)
    except (RuntimeError, ValueError, OSError, KeyError) as error:
        print(f"FAIL candidate range: {error}", file=sys.stderr)
        return 1

    def check_build():
        rehearsal = json.loads(args.rehearsal_environment.read_text())
        intended = json.loads(args.intended_environment.read_text())
        compare_environments(rehearsal, intended, args.head)

    def check_versions():
        check_staged(args.platform_artifacts, args.verified_release, args.tag)

    checks = (
        ("source package version", lambda: check_release_source_version(args.tag)),
        ("DCO", lambda: check_dco(args.base, args.head)),
        ("ci-matrix-gate", lambda: check_matrix(args.repo, args.pr, args.base, args.head)),
        ("CodeQL", lambda: check_codeql(args.repo, args.pr, args.head)),
        ("RustSec", check_dependencies),
        *((("build environment", check_build), ("native binary versions", check_versions))
          if not args.before_rehearsal else ()),
        ("candidate range still current", lambda: check_exact_pr(args.repo, args.pr, args.base, args.head)),
    )
    failed = False
    for name, check in checks:
        try:
            check()
        except (RuntimeError, ValueError, OSError, KeyError) as error:
            print(f"FAIL {name}: {error}", file=sys.stderr)
            failed = True
        else:
            print(f"OK {name}")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
