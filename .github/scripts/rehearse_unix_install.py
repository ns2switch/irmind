"""Rehearse the verified shell installer with signed native artifacts."""

import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib


# The fixture replaces only the download transport. The checksum, Sigstore
# identity, and provenance verifiers still run in the installer.
LOCAL_DOWNLOAD = r'''download() {
  case "$1" in
    "$base/"*) name=${1#"$base/"} ;;
    *) fail 'unexpected rehearsal URL' ;;
  esac
  case "$name" in ''|*[!A-Za-z0-9._-]*|.*) fail 'unexpected rehearsal asset' ;; esac
  cp "$IRMIND_REHEARSAL_ASSETS/$name" "$2" || fail 'missing rehearsal asset'
}'''

TARGETS = {
    ("Linux", "x86_64"): "linux-x86_64",
    ("Linux", "aarch64"): "linux-aarch64",
    ("Darwin", "arm64"): "macos-aarch64",
    ("Darwin", "x86_64"): "macos-x86_64",
}


def shell_fixture(source):
    source, replacements = re.subn(r"(?ms)^download\(\) \{.*?^}", lambda _: LOCAL_DOWNLOAD, source)
    identity = "@refs/tags/$version"
    if replacements != 1 or source.count(identity) != 1:
        raise SystemExit("Unexpected shell installer structure")
    return source.replace(identity, "@$GITHUB_REF")


def install(script, version, destination, env):
    subprocess.run(["sh", script, version, destination], check=True, env=env)
    result = subprocess.check_output([destination / "irmind", "--version"], text=True).strip()
    if result != f"irmind {version.removeprefix('v')}":
        raise SystemExit("Installed CLI reported the wrong version")


def main():
    source_ref = os.environ["GITHUB_REF"]
    if not source_ref.startswith("refs/heads/"):
        raise SystemExit("The install rehearsal requires a signed branch artifact")
    if not (shutil.which("cosign") and shutil.which("gh")):
        raise SystemExit("The install rehearsal requires Cosign and GitHub CLI")
    target = TARGETS.get((platform.system(), platform.machine()))
    if target is None:
        raise SystemExit("Unsupported native rehearsal platform")
    repo = os.environ["GITHUB_REPOSITORY"]
    assets = Path(sys.argv[1]).resolve(strict=True)
    names = {name: assets / f"{name}-{target}" for name in ("irmind", "irmind-evtx")}
    for file in names.values():
        subprocess.run(["gh", "attestation", "verify", file, "-R", repo,
                        "--source-ref", source_ref, "--source-digest", os.environ["GITHUB_SHA"],
                        "--signer-workflow", f"{repo}/.github/workflows/ci.yml"], check=True,
                       stdout=subprocess.DEVNULL)
    package = tomllib.loads(Path("crates/bin/Cargo.toml").read_text(encoding="utf-8"))["package"]
    version = f"v{package['version']}"
    original = Path("install.sh").resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="irmind-rehearsal-", dir=Path.home()) as temp:
        root = Path(temp)
        script = root / "install-rehearsal.sh"
        script.write_text(shell_fixture(original.read_text(encoding="utf-8")), encoding="utf-8")
        env = os.environ | {"IRMIND_REHEARSAL_ASSETS": str(assets)}
        install(script, version, root / "clean", env)
        install(original, "v0.8.15", root / "upgrade", os.environ)
        install(script, version, root / "upgrade", env)
        for directory in ("clean", "upgrade"):
            for name, file in names.items():
                if (root / directory / name).read_bytes() != file.read_bytes():
                    raise SystemExit(f"The installed binary differs from its signed artifact: {name}")
    print("Signed shell installer and previous-release upgrade passed")


if __name__ == "__main__":
    main()
