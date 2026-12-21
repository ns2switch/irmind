import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from check_release_binary_versions import (
    LOG, PROOF, TARGETS, bind_built_helper, check_native, check_staged, helper_artifact, names, sha256,
)


class VersionEvidenceTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.release = self.root / "release"
        self.release.mkdir()
        self.manifest = self.root / "helpers/evtx/Cargo.toml"
        self.manifest.parent.mkdir(parents=True)
        self.manifest.touch()

    def prepare(self, target, version="0.8.12"):
        directory = self.root / target
        directory.mkdir()
        main, helper = (directory / name for name in names(target))
        main.write_bytes(b"cli payload")
        helper.write_bytes(b"helper payload")
        artifact = {
            "reason": "compiler-artifact",
            "target": {"name": "irmind-evtx", "kind": ["bin"]},
            "executable": str(helper),
            "package_id": f"path+file:///build/helpers/evtx#irmind-evtx@{version}",
            "manifest_path": str(self.manifest),
        }
        (directory / LOG).write_text(json.dumps(artifact) + "\n", encoding="utf-8")
        return directory, helper

    def stage(self):
        checksums = []
        for target in TARGETS:
            directory, helper = self.prepare(target)
            with patch("check_release_binary_versions.subprocess.check_output", return_value="irmind 0.8.12\n"):
                check_native(directory, target, "v0.8.12",
                             bind_built_helper(directory / LOG, helper, self.manifest))
            for component, name in zip(("irmind", "irmind-evtx"), names(target), strict=True):
                suffix = ".exe" if name.endswith(".exe") else ""
                final = self.release / f"{component}-{target}{suffix}"
                final.write_bytes((directory / name).read_bytes())
                checksums.append(f"{sha256(final)}  {final.name}\n")
        (self.release / "SHA256SUMS").write_text("".join(checksums), encoding="utf-8")

    def test_all_five_and_reject_swapped_release_helper(self):
        self.stage()
        check_staged(self.root, self.release, "v0.8.12")
        (self.release / "irmind-evtx-macos-x86_64").write_bytes(b"wrong")
        with self.assertRaisesRegex(ValueError, "macos-x86_64.*irmind-evtx"):
            check_staged(self.root, self.release, "v0.8.12")

    def test_reject_modified_cargo_log(self):
        self.stage()
        log = self.root / TARGETS[0] / LOG
        log.write_text(log.read_text().replace("file:///build", "file:///unrelated"), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Cargo record"):
            check_staged(self.root, self.release, "v0.8.12")

    def test_fail_old_helper_and_wrong_main_version(self):
        target = TARGETS[0]
        directory, helper = self.prepare(target, "0.8.11")
        with self.assertRaisesRegex(ValueError, "Cargo built irmind-evtx 0.8.11"):
            check_native(directory, target, "v0.8.12", sha256(helper))
        log = directory / LOG
        log.write_text(log.read_text().replace("0.8.11", "0.8.12"), encoding="utf-8")
        with patch("check_release_binary_versions.subprocess.check_output", return_value="irmind 0.8.11\n"):
            with self.assertRaisesRegex(ValueError, "expected irmind 0.8.12"):
                check_native(directory, target, "v0.8.12", sha256(helper))
        self.assertFalse((directory / PROOF).exists())

    def test_parse_windows_cargo_record_on_the_signing_runner(self):
        target = "windows-x86_64"
        directory, _ = self.prepare(target)
        log = directory / LOG
        artifact = json.loads(log.read_text(encoding="utf-8"))
        artifact.update(
            package_id="path+file:///C:/workspace/helpers/evtx#irmind-evtx@0.8.12",
            manifest_path=r"C:\workspace\helpers\evtx\Cargo.toml",
            executable=r"C:\target\x86_64-pc-windows-msvc\release\irmind-evtx.exe",
        )
        log.write_text(json.dumps(artifact) + "\n", encoding="utf-8")
        self.assertEqual(helper_artifact(log), (artifact, "0.8.12"))

    def test_reject_cargo_artifact_from_other_executable(self):
        directory, helper = self.prepare(TARGETS[0])
        copy = directory / "other"
        copy.write_bytes(helper.read_bytes())
        with self.assertRaisesRegex(ValueError, "not the helper"):
            bind_built_helper(directory / LOG, copy, self.manifest)


if __name__ == "__main__":
    unittest.main()
