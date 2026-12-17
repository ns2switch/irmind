"""Run Linux release compilation in the recorded OCI and toolchain environment."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

LOCK = Path(".github/release-environment/linux.json")
INNER = ".github/scripts/pinned_linux_release.sh"
DIGEST = re.compile(r"[0-9a-f]{64}")
IMAGE = re.compile(r"ubuntu@sha256:[0-9a-f]{64}")
ARCHITECTURES = {
    "linux-x86_64": ("linux/amd64", "jammy", "x86_64-unknown-linux-gnu", "python3.11"),
    "linux-aarch64": ("linux/arm64", "noble", "aarch64-unknown-linux-gnu", "python3"),
}


def read_lock(contents):
    lock = json.loads(contents)
    if (not re.fullmatch(r"\d{8}T\d{6}Z", lock["ubuntu_snapshot"])
            or not re.fullmatch(r"\d+\.\d+\.\d+", lock["rust_version"])
            or not re.fullmatch(r"\d+\.\d+\.\d+", lock["mold_version"])
            or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", lock["rust_archive_date"])
            or lock["targets"].keys() != ARCHITECTURES.keys()):
        raise ValueError("Invalid Linux release toolchain lock")
    for destination, values in lock["targets"].items():
        if tuple(values[key] for key in ("platform", "suite", "triplet", "python")) != ARCHITECTURES[destination]:
            raise ValueError(f"Wrong native platform in release lock for {destination}")
        pins = ("rustc", "cargo", "rust-std", "mold") if destination == "linux-x86_64" else ("rustc", "cargo", "rust-std")
        if destination == "linux-x86_64":
            pins += ("python_sha256",)
            if not re.fullmatch(r"3\.11\.\d+", values["python_version"]):
                raise ValueError("Invalid Jammy build Python version")
        if not IMAGE.fullmatch(values["image"]) or not all(DIGEST.fullmatch(values[key]) for key in pins):
            raise ValueError(f"Missing immutable digests for {destination}")
    return lock


def command(destination, mode, runner, baseline, workspace, ca_bundle, contents):
    lock = read_lock(contents)
    values = lock["targets"][destination]
    environment = {
        "DESTINATION": destination,
        "RUNNER_LABEL": runner,
        "BASELINE": baseline,
        "ImageOS": os.environ.get("ImageOS", "local"),
        "ImageVersion": os.environ.get("ImageVersion", "local"),
        "OCI_IMAGE": values["image"],
        "LOCK_SHA256": hashlib.sha256(contents).hexdigest(),
        "UBUNTU_SNAPSHOT": lock["ubuntu_snapshot"],
        "UBUNTU_SUITE": values["suite"],
        "BUILD_PYTHON": values["python"],
        "BUILD_PYTHON_VERSION": values.get("python_version", ""),
        "BUILD_PYTHON_SHA256": values.get("python_sha256", ""),
        "RUST_VERSION": lock["rust_version"],
        "RUST_ARCHIVE_DATE": lock["rust_archive_date"],
        "RUST_TRIPLET": values["triplet"],
        "RUSTC_SHA256": values["rustc"],
        "CARGO_SHA256": values["cargo"],
        "RUST_STD_SHA256": values["rust-std"],
        "MOLD_VERSION": lock["mold_version"],
        "MOLD_SHA256": values.get("mold", ""),
        "HOST_UID": str(os.getuid()),
        "HOST_GID": str(os.getgid()),
    }
    options = [
        "docker", "run", "--rm", "--platform", values["platform"],
        "--security-opt", "no-new-privileges", "--workdir", "/workspace",
        "--mount", f"type=bind,source={workspace},target=/workspace",
        "--mount", f"type=bind,source={ca_bundle},target=/runner-ca.pem,readonly",
    ]
    for key, value in environment.items():
        options.extend(("--env", f"{key}={value}"))
    return options + [values["image"], "/bin/bash", INNER, mode]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", choices=ARCHITECTURES)
    parser.add_argument("mode", choices=("observe", "build", "toolchain", "linker"))
    parser.add_argument("runner")
    parser.add_argument("--baseline", default="")
    args = parser.parse_args()
    if args.baseline and not re.fullmatch(r"[0-9a-f]{40}", args.baseline):
        parser.error("--baseline must be a full mapping replay commit")
    workspace = Path.cwd()
    ca_bundle = Path("/etc/ssl/certs/ca-certificates.crt")
    subprocess.run(command(args.destination, args.mode, args.runner, args.baseline,
                           workspace, ca_bundle, LOCK.read_bytes()), check=True)


if __name__ == "__main__":
    main()
