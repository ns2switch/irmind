"""Install published assets with the unmodified installer and check both binaries."""

from filecmp import cmp
import os
from pathlib import Path
import subprocess
import tempfile


def install(version, destination):
    if os.name == "nt":
        command = ["pwsh", "-NoProfile", "-File", "./install.ps1",
                   "-Version", version, "-InstallDir", str(destination)]
        suffix = ".exe"
    else:
        command = ["sh", "install.sh", version, str(destination)]
        suffix = ""
    subprocess.run(command, check=True)
    binary, helper = (destination / (name + suffix) for name in ("irmind", "irmind-evtx"))
    result = subprocess.check_output([binary, "--version"], text=True).strip()
    if result != f"irmind {version.removeprefix('v')}":
        raise RuntimeError(f"Incorrect version from installed IRMind: {result}")
    if not helper.is_file():
        raise RuntimeError("The installed EVTX helper is missing")
    return binary, helper


def main():
    release = os.environ["GITHUB_REF_NAME"]
    with tempfile.TemporaryDirectory(prefix="irmind-install-check-", dir=Path.home()) as temporary:
        root = Path(temporary)
        clean = install(release, root / "clean")
        if release == "v0.8.15":
            install("v0.8.14", root / "upgrade")
            upgraded = install(release, root / "upgrade")
            for fresh, updated in zip(clean, upgraded, strict=True):
                if not cmp(fresh, updated, shallow=False):
                    raise RuntimeError(f"The upgraded {fresh.name} differs from the clean install")


if __name__ == "__main__":
    main()
