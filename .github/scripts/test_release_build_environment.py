"""Require a complete, commit-bound build environment before release signing."""

import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from release_build_environment import (
    FILENAME, NATIVE_FIELDS, PLATFORMS, annotate_sbom, assemble, compare_native_hosts, write_json,
)
from run_pinned_linux_release import LOCK, REPOSITORY, command, read_lock


class BuildEnvironmentTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.artifacts = Path(temporary.name)
        self.commit = "f" * 40
        self.reports = {}
        self.lock_bytes = LOCK.read_bytes()
        self.lock = read_lock(self.lock_bytes)
        self.image = REPOSITORY + "@sha256:" + "b" * 64
        self.image_path = self.artifacts / "linux-image.json"
        write_json(self.image_path, {"image": self.image,
                                    "toolchain_lock_sha256": hashlib.sha256(self.lock_bytes).hexdigest()})
        for destination, (system, _, _) in PLATFORMS.items():
            self.reports[destination] = {
                "destination": destination,
                "source_commit": self.commit,
                "runner_label": "pinned-runner",
                "image_os": "runner-image",
                "image_version": "123.1",
                "rustc": "1.95.0",
                "cargo": "1.95.0",
                "native": dict.fromkeys(NATIVE_FIELDS[system], "1.0"),
            }
            if destination in self.lock["targets"]:
                self.reports[destination].update(
                    container_image=self.image,
                    toolchain_lock_sha256=hashlib.sha256(self.lock_bytes).hexdigest(),
                    ubuntu_snapshot=self.lock["ubuntu_snapshot"],
                )
            (self.artifacts / destination).mkdir()
            self.write_report(destination)

    def write_report(self, destination):
        write_json(self.artifacts / destination / FILENAME, self.reports[destination])

    def test_all_five_platform_reports_are_included(self):
        report = assemble(self.artifacts, self.commit, self.image_path)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["source_commit"], self.commit)
        self.assertEqual(report["targets"], self.reports)

    def test_missing_target_blocks_assembly(self):
        (self.artifacts / "linux-aarch64" / FILENAME).unlink()
        with self.assertRaises(FileNotFoundError):
            assemble(self.artifacts, self.commit, self.image_path)

    def test_report_for_another_commit_or_target_is_rejected(self):
        for key, value in (("source_commit", "0" * 40), ("destination", "macos-aarch64")):
            with self.subTest(key=key):
                report = self.reports["macos-x86_64"]
                original, report[key] = report[key], value
                self.write_report("macos-x86_64")
                with self.assertRaisesRegex(ValueError, "wrong commit or target"):
                    assemble(self.artifacts, self.commit, self.image_path)
                report[key] = original
                self.write_report("macos-x86_64")

    def test_missing_native_version_blocks_assembly(self):
        self.reports["windows-x86_64"]["native"]["linker"] = ""
        self.write_report("windows-x86_64")
        with self.assertRaisesRegex(ValueError, "missing required tool versions"):
            assemble(self.artifacts, self.commit, self.image_path)

    def test_linux_report_must_match_reviewed_digest(self):
        self.reports["linux-aarch64"]["container_image"] = "ubuntu@sha256:" + "a" * 64
        self.write_report("linux-aarch64")
        with self.assertRaisesRegex(ValueError, "not compiled with the pinned image"):
            assemble(self.artifacts, self.commit, self.image_path)

    def test_all_linux_phases_launch_the_same_platform_and_image(self):
        for target, entry in self.lock["targets"].items():
            for mode in ("observe", "build"):
                args = command(target, mode, "native-runner", "", Path("/workspace"),
                               self.lock_bytes, self.image_path.read_bytes())
                self.assertEqual(args[args.index("--platform") + 1], entry["platform"])
                self.assertEqual(args[-4], self.image)
                self.assertNotIn(entry["image"], args)
                self.assertIn("no-new-privileges", args)

    def test_stale_toolchain_image_is_rejected(self):
        write_json(self.image_path, {"image": self.image, "toolchain_lock_sha256": "0" * 64})
        with self.assertRaisesRegex(ValueError, "match the reviewed toolchain lock"):
            assemble(self.artifacts, self.commit, self.image_path)

    def test_native_image_drift_warns_and_linux_toolchain_drift_blocks(self):
        rehearsal = assemble(self.artifacts, self.commit, self.image_path)
        tag = copy.deepcopy(rehearsal)
        tag["targets"]["macos-x86_64"]["image_version"] = "different"
        tag["targets"]["linux-x86_64"]["image_version"] = "different host, same container"
        with contextlib.redirect_stdout(io.StringIO()) as output:
            compare_native_hosts(rehearsal, tag)
        self.assertIn("::warning::macos-x86_64", output.getvalue())
        with self.assertRaisesRegex(ValueError, "macos-x86_64"):
            compare_native_hosts(rehearsal, tag, strict_native=True)
        self.assertNotIn("linux-x86_64", output.getvalue())
        tag["targets"]["linux-x86_64"]["native"]["compiler"] = "different"
        with self.assertRaisesRegex(ValueError, "Linux build inputs differ"):
            compare_native_hosts(rehearsal, tag)

    def test_spdx_annotation_preserves_existing_inventory(self):
        path = self.artifacts / "sbom.json"
        existing = {
            "creationInfo": {"created": "2026-01-02T03:04:05Z"},
            "packages": [{"name": "synthetic package"}],
        }
        write_json(path, existing)
        annotate_sbom(assemble(self.artifacts, self.commit, self.image_path), path)
        after = json.loads(path.read_bytes())
        self.assertEqual(after["packages"], existing["packages"])
        self.assertIn(self.image, after["annotations"][0]["comment"])


if __name__ == "__main__":
    unittest.main()
