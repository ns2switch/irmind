"""Construct one native architecture of the reusable release toolchain image."""
import argparse
from pathlib import Path
import subprocess

from run_pinned_linux_release import ARCHITECTURES, LOCK, REPOSITORY, read_lock


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", choices=ARCHITECTURES)
    parser.add_argument("tag")
    args = parser.parse_args()
    lock = read_lock(LOCK.read_bytes())
    target = lock["targets"][args.destination]
    values = {
        "BASE": target["image"],
        "UBUNTU_SNAPSHOT": lock["ubuntu_snapshot"],
        "UBUNTU_SUITE": target["suite"],
        "BUILD_PYTHON": target["python"],
        "BUILD_PYTHON_VERSION": target.get("python_version", ""),
        "BUILD_PYTHON_SHA256": target.get("python_sha256", ""),
        "RUST_VERSION": lock["rust_version"],
        "RUST_ARCHIVE_DATE": lock["rust_archive_date"],
        "RUST_TRIPLET": target["triplet"],
        "RUSTC_SHA256": target["rustc"],
        "CARGO_SHA256": target["cargo"],
        "RUST_STD_SHA256": target["rust-std"],
        "MOLD_VERSION": lock["mold_version"],
        "MOLD_SHA256": target.get("mold", ""),
    }
    ref = f"{REPOSITORY}:{args.tag}"
    command = ["docker", "buildx", "build", "--load", "--provenance=false", "--sbom=false",
               "--platform", target["platform"], "--tag", ref,
               "--secret", "id=runner_ca,src=/etc/ssl/certs/ca-certificates.crt"]
    for name, value in values.items():
        command.extend(("--build-arg", f"{name}={value}"))
    subprocess.run([*command, str(Path(".github/release-environment"))], check=True)
    subprocess.run(["docker", "run", "--rm", ref, "rustc", "-vV"], check=True)
    subprocess.run(["docker", "push", ref], check=True)


if __name__ == "__main__":
    main()
