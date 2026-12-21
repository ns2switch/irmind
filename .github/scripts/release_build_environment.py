"""Record native build tools and assemble the five signed release reports."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess

from build_release_binaries import PLATFORMS
from run_pinned_linux_release import LOCK, PREBUILT, read_lock, read_prebuilt

FILENAME = "BUILD-ENVIRONMENT.json"
NATIVE_FIELDS = {
    "linux": ("os", "compiler", "linker"),
    "darwin": ("os", "xcode", "macos_sdk_version", "macos_sdk_build", "compiler", "linker"),
    "win32": ("os", "visual_studio", "msvc_toolset", "windows_sdk", "compiler", "linker"),
}


def version(*command):
    return subprocess.check_output(command, text=True, stderr=subprocess.STDOUT).strip()


def native_versions(destination):
    system = PLATFORMS[destination][0]
    if system == "linux":
        linker = "mold" if destination == "linux-x86_64" else version("cc", "-print-prog-name=ld")
        return {
            "os": platform.release(),
            "compiler": version("cc", "--version").splitlines()[0],
            "linker": version(linker, "--version").splitlines()[0],
        }
    if system == "darwin":
        sdk = ("xcrun", "--sdk", "macosx")
        return {
            "os": version("sw_vers"),
            "xcode": version("xcodebuild", "-version"),
            "macos_sdk_version": version(*sdk, "--show-sdk-version"),
            "macos_sdk_build": version(*sdk, "--show-sdk-build-version"),
            "compiler": version(*sdk, "clang", "--version").splitlines()[0],
            "linker": version(*sdk, "ld", "-v").splitlines()[0],
        }
    return {
        "os": platform.version(),
        "visual_studio": os.environ["IRMIND_VISUAL_STUDIO_VERSION"],
        "msvc_toolset": os.environ["VCToolsVersion"],
        "windows_sdk": os.environ["WindowsSDKVersion"].rstrip("\\/"),
        "compiler": os.environ["IRMIND_CL_VERSION"],
        "linker": os.environ["IRMIND_LINK_VERSION"],
    }


def record(destination, runner, commit):
    report = {
        "source_commit": commit,
        "destination": destination,
        "runner_label": runner,
        "image_os": os.environ["ImageOS"],
        "image_version": os.environ["ImageVersion"],
        "rustc": version("rustc", "-vV"),
        "cargo": version("cargo", "-vV"),
        "native": native_versions(destination),
    }
    if destination.startswith("linux-"):
        report["container_image"] = os.environ["OCI_IMAGE"]
        report["toolchain_lock_sha256"] = os.environ["LOCK_SHA256"]
        report["ubuntu_snapshot"] = os.environ["UBUNTU_SNAPSHOT"]
    return report


def validate(report, destination, commit):
    if report.get("source_commit") != commit or report.get("destination") != destination:
        raise ValueError(f"Build environment for {destination} has the wrong commit or target")
    fields = (report.get(key) for key in ("runner_label", "image_os", "image_version", "rustc", "cargo"))
    native = report.get("native", {})
    values = (*fields, *(native.get(key) for key in NATIVE_FIELDS[PLATFORMS[destination][0]]))
    if not all(isinstance(value, str) and value.strip() for value in values):
        raise ValueError(f"Build environment for {destination} is missing required tool versions")


def assemble(artifacts, commit, image_path=PREBUILT):
    targets = {}
    contents = LOCK.read_bytes()
    lock = read_lock(contents)
    image = read_prebuilt(contents, image_path.read_bytes())
    for destination in PLATFORMS:
        path = artifacts / destination / FILENAME
        report = json.loads(path.read_text(encoding="utf-8"))
        validate(report, destination, commit)
        if destination in lock["targets"]:
            expected = {
                "container_image": image,
                "toolchain_lock_sha256": hashlib.sha256(contents).hexdigest(),
                "ubuntu_snapshot": lock["ubuntu_snapshot"],
            }
            if any(report.get(key) != value for key, value in expected.items()):
                raise ValueError(f"{destination} was not compiled with the pinned image and toolchain")
        targets[destination] = report
    return {"schema_version": 1, "source_commit": commit, "targets": targets}


def write_json(path, report):
    path.write_bytes((json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8"))


def annotate_sbom(environment, path):
    doc = json.loads(path.read_text(encoding="utf-8"))
    identities = {
        target: info["container_image"] for target, info in environment["targets"].items()
        if target.startswith("linux-")
    }
    annotation = {
        "annotationDate": doc["creationInfo"]["created"],
        "annotationType": "OTHER",
        "annotator": "Tool: IRMind release workflow",
        "comment": "Linux OCI build images: " + json.dumps(identities, sort_keys=True),
    }
    doc.setdefault("annotations", []).append(annotation)
    write_json(path, doc)


def compare_native_hosts(rehearsal, build, *, strict_native=False):
    if rehearsal["source_commit"] != build["source_commit"]:
        raise ValueError("The signed rehearsal does not match the release commit")
    if set(rehearsal["targets"]) != set(build["targets"]) or set(build["targets"]) != set(PLATFORMS):
        raise ValueError("The signed rehearsal must cover all five targets")
    for target, actual in build["targets"].items():
        expected = rehearsal["targets"][target]
        if target.startswith("linux-"):
            keys = ("container_image", "toolchain_lock_sha256", "ubuntu_snapshot", "rustc", "cargo")
            if (any(actual[key] != expected[key] for key in keys)
                    or any(actual["native"][key] != expected["native"][key] for key in ("compiler", "linker"))):
                raise ValueError(f"{target}: Linux build inputs differ from the signed rehearsal")
        elif actual != expected:
            message = f"{target}: native runner image or toolchain differs from the signed rehearsal"
            if strict_native:
                raise ValueError(message)
            print(f"::warning::{message}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    native = modes.add_parser("record")
    native.add_argument("destination", choices=PLATFORMS)
    native.add_argument("runner")
    native.add_argument("output", type=Path)
    aggregate = modes.add_parser("assemble")
    aggregate.add_argument("artifacts", type=Path)
    aggregate.add_argument("output", type=Path)
    sbom = modes.add_parser("annotate-sbom")
    sbom.add_argument("environment", type=Path)
    sbom.add_argument("output", nargs="+", type=Path)
    compare = modes.add_parser("compare")
    compare.add_argument("rehearsal", type=Path)
    compare.add_argument("environment", type=Path)
    compare.add_argument("--strict-native", action="store_true")
    args = parser.parse_args()
    if args.mode == "annotate-sbom":
        environment = json.loads(args.environment.read_bytes())
        for path in args.output:
            annotate_sbom(environment, path)
        return
    if args.mode == "compare":
        compare_native_hosts(json.loads(args.rehearsal.read_bytes()),
                             json.loads(args.environment.read_bytes()), strict_native=args.strict_native)
        return
    commit = version("git", "rev-parse", "HEAD")
    if args.mode == "record":
        report = record(args.destination, args.runner, commit)
        validate(report, args.destination, commit)
    else:
        report = assemble(args.artifacts, commit)
    write_json(args.output, report)


if __name__ == "__main__":
    main()
