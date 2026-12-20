"""Verify native CLI versions and bind Cargo's helper artifact to release bytes."""

import argparse
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re
import subprocess
import sys

from release_version import release_kind

TARGETS = (
    "linux-x86_64", "linux-aarch64", "macos-aarch64", "macos-x86_64", "windows-x86_64",
)
LOG = "EVTX-CARGO-BUILD.jsonl"
PROOF = "BINARY-VERSIONS.json"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def helper_artifact(log):
    artifacts = []
    for line in log.read_text(encoding="utf-8").splitlines():
        item = json.loads(line)
        if (item.get("reason") == "compiler-artifact" and item.get("executable")
                and item["target"]["name"] == "irmind-evtx"
                and item["target"]["kind"] == ["bin"]):
            artifacts.append(item)
    if len(artifacts) != 1:
        raise ValueError(f"{log}: expected one irmind-evtx compiler-artifact")
    artifact = artifacts[0]
    package_id = artifact["package_id"]
    prefix, _, package = package_id.rpartition("#")
    name, separator, version = package.partition("@")
    if (not prefix.startswith("path+file:") or name != "irmind-evtx" or not separator
            or PureWindowsPath(artifact["manifest_path"]).parts[-3:]
                != ("helpers", "evtx", "Cargo.toml")):
        raise ValueError(f"{log}: expected the local irmind-evtx package")
    return artifact, version


def bind_built_helper(log, binary, manifest):
    artifact, _ = helper_artifact(log)
    if (Path(artifact["executable"]).resolve() != binary.resolve(strict=True)
            or Path(artifact["manifest_path"]).resolve() != manifest.resolve(strict=True)):
        raise ValueError("Cargo's selected artifact is not the helper built for distribution")
    return sha256(binary)


def names(target):
    extension = ".exe" if target.startswith("windows-") else ""
    return f"irmind{extension}", f"irmind-evtx{extension}"


def check_native(directory, target, tag, built_helper_sha):
    release_kind(tag)
    expected = tag[1:]
    log = directory / LOG
    main, helper = names(target)
    artifact, helper_version = helper_artifact(log)
    if helper_version != expected:
        raise ValueError(f"{target}: Cargo built irmind-evtx {helper_version}, expected {expected}")
    if sha256(directory / helper) != built_helper_sha:
        raise ValueError(f"{target}: packaged helper differs from the Cargo artifact")
    binary = directory / main
    actual = subprocess.check_output([str(binary.resolve()), "--version"], text=True).strip()
    if actual != f"irmind {expected}":
        raise ValueError(f"{target}: expected irmind {expected}, got {actual!r}")
    proof = {
        "target": target,
        "irmind_version_output": actual,
        "irmind_sha256": sha256(binary),
        "helper_package_id": artifact["package_id"],
        "helper_sha256": built_helper_sha,
        "cargo_log_sha256": sha256(log),
    }
    (directory / PROOF).write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
    print(f"{target}: both versions {expected}; Cargo log SHA-256 {proof['cargo_log_sha256']}")


def check_staged(artifacts, release, tag):
    """Match per-target native results to the checksum list and final payload."""
    release_kind(tag)
    expected = tag[1:]
    checksums = {}
    manifest = release / "SHA256SUMS"
    for line in manifest.read_text(encoding="utf-8").splitlines():
        digest, filename = line.split(maxsplit=1)
        if filename in checksums or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError(f"{manifest}: malformed or duplicate checksum for {filename}")
        checksums[filename] = digest
    for target in TARGETS:
        directory = artifacts / target
        proof = json.loads((directory / PROOF).read_text(encoding="utf-8"))
        log = directory / LOG
        artifact, helper_version = helper_artifact(log)
        if (proof["target"] != target or proof["irmind_version_output"] != f"irmind {expected}"
                or helper_version != expected or proof["helper_package_id"] != artifact["package_id"]
                or proof["cargo_log_sha256"] != sha256(log)):
            raise ValueError(f"{target}: version proof and Cargo record do not match {tag}")
        extension = ".exe" if target.startswith("windows-") else ""
        for component, field in (("irmind", "irmind_sha256"), ("irmind-evtx", "helper_sha256")):
            filename = f"{component}-{target}{extension}"
            if proof[field] != checksums.get(filename) or proof[field] != sha256(release / filename):
                raise ValueError(f"{target}: {component} does not match the release checksum list")
        print(f"{target}: verified {tag}; Cargo log SHA-256 {proof['cargo_log_sha256']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("release", type=Path)
    parser.add_argument("tag")
    args = parser.parse_args()
    try:
        check_staged(args.artifacts, args.release, args.tag)
    except (OSError, ValueError, KeyError) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
