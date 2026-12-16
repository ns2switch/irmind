#!/usr/bin/env python3
"""Require an author-matching DCO sign-off on every commit in a PR."""

import os
import re
import subprocess
import sys


SHA = re.compile(r"[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?\Z")
SIGNOFF = re.compile(r"Signed-off-by:\s+.+\s+<([^<>\s]+@[^<>\s]+)>\Z", re.I)

REMEDIATION_PATH = ".github/dco-remediations.txt"
FULL_SHA1 = r"[0-9a-f]{40}"
DECLARATION = re.compile(
    r"I, [^\r\n<>]+ <([^<>\s]+@[^<>\s]+)>, hereby add my Signed-off-by to these commits: "
    rf"({FULL_SHA1}(?:, {FULL_SHA1})*)"
)
BLAME_HEADER = re.compile(r"([0-9a-f]{40}(?:[0-9a-f]{24})?) [0-9]+ ([0-9]+)(?: [0-9]+)?")


def git(*args: str, input_text: str | None = None) -> str:
    return subprocess.run(
        ["git", *args],
        input=input_text,
        text=True,
        capture_output=True,
        check=True,
    ).stdout


def author_email(commit: str) -> str:
    return git("show", "-s", "--format=%ae", commit).strip().casefold()


def signed_by(commit: str, email: str) -> bool:
    message = git("show", "-s", "--format=%B", commit)
    trailers = git("interpret-trailers", "--parse", input_text=message)
    return any(
        (match := SIGNOFF.fullmatch(line.strip()))
        and match.group(1).casefold() == email
        for line in trailers.splitlines()
    )


def base_remediations(base: str) -> dict[str, set[str]]:
    entry = git("ls-tree", base, "--", REMEDIATION_PATH)
    if not entry.startswith(("100644 blob ", "100755 blob ")):
        return {}
    lines = git("show", f"{base}:{REMEDIATION_PATH}").splitlines()
    introduction = {}
    for line in git("blame", "--root", "--line-porcelain", base, "--", REMEDIATION_PATH).splitlines():
        if match := BLAME_HEADER.fullmatch(line):
            introduction[int(match[2])] = match[1]

    remediations: dict[str, set[str]] = {}
    for index, line in enumerate(lines, start=1):
        declaration = DECLARATION.fullmatch(line)
        if declaration is None:
            continue
        email, commits = declaration.groups()
        email = email.casefold()
        introducer = introduction.get(index)
        if introducer is None or author_email(introducer) != email or not signed_by(introducer, email):
            continue
        for commit in commits.split(", "):
            remediations.setdefault(commit, set()).add(email)
    return remediations


def main() -> int:
    base = os.environ.get("BASE_SHA", "")
    head = os.environ.get("HEAD_SHA", "")
    if not SHA.fullmatch(base) or not SHA.fullmatch(head):
        print("DCO: BASE_SHA and HEAD_SHA must be full commit hashes", file=sys.stderr)
        return 2
    commits = git("rev-list", "--reverse", f"{base}..{head}").splitlines()
    if not commits:
        print("DCO: no commits found in the pull request range", file=sys.stderr)
        return 2
    missing = []
    remediations = None
    for commit in commits:
        email = author_email(commit)
        if signed_by(commit, email):
            continue
        if remediations is None:
            remediations = base_remediations(base)
        if email in remediations.get(commit, ()):
            print(f"DCO: remediated {commit} from {REMEDIATION_PATH} in base")
        else:
            missing.append(commit[:12])
    if missing:
        print("DCO: missing author Signed-off-by on: " + ", ".join(missing), file=sys.stderr)
        return 1
    print(f"DCO: verified {len(commits)} commits")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
