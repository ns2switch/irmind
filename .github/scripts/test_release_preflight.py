import copy
from datetime import date
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import release_preflight as check  # noqa: E402

REPO = "owner/project"
BASE = "a" * 40
HEAD = "b" * 40
PR = {"number": 12, "base": {"ref": "main", "sha": BASE}, "head": {"sha": HEAD}}


class ReleasePreflightTest(unittest.TestCase):
    def test_audit_exceptions_cover_every_manifest_and_target_through_expiry(self):
        with patch.object(check, "run", return_value="irmind v0.8.15\nzbus-lock-only v4.4.0 (*)") as run:
            check.check_audit_exceptions(check.MANIFEST_DIRS, date(2027, 1, 24))
        self.assertEqual(len(run.call_args_list), len(check.MANIFEST_DIRS))
        for call, directory in zip(run.call_args_list, check.MANIFEST_DIRS, strict=True):
            self.assertEqual(call.args, (
                "cargo", "tree", "--manifest-path", str(directory / "Cargo.toml"), "--locked",
                "--workspace", "--all-features", "--target", "all",
                "--edges", "normal,build,dev", "--prefix", "none", "--format", "{p}",
            ))

    def test_audit_exceptions_reject_active_crates_empty_graph_and_expiry(self):
        for crate in check.AUDIT_IGNORES.values():
            with self.subTest(crate=crate):
                with patch.object(check, "run", return_value=f"irmind v0.8.15\n{crate} v4.4.0 (*)"):
                    with self.assertRaisesRegex(RuntimeError, rf"\b{crate} in the resolved Cargo graph"):
                        check.check_audit_exceptions(check.MANIFEST_DIRS, date(2027, 1, 24))
        with patch.object(check, "run", return_value="") as run:
            with self.assertRaisesRegex(RuntimeError, "No packages"):
                check.check_audit_exceptions(check.MANIFEST_DIRS, date(2027, 1, 24))
            run.reset_mock()
            with self.assertRaisesRegex(RuntimeError, "expired"):
                check.check_audit_exceptions(check.MANIFEST_DIRS, date(2027, 1, 25))
            run.assert_not_called()

    def test_audit_passes_only_the_documented_advisory_ids(self):
        with patch.object(check, "run") as run:
            check.audit_lockfile(Path("."))
        run.assert_called_once_with("cargo", "audit", "--file", "Cargo.lock",
                                    "--ignore", "RUSTSEC-2026-0370",
                                    "--ignore", "RUSTSEC-2026-0371",
                                    "--ignore", "RUSTSEC-2026-0372",
                                    "--ignore", "RUSTSEC-2026-0724")

    def test_source_release_version_and_stale_helper_lock(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for name, manifest in check.SHIPPING_MANIFESTS.items():
                target = root / manifest
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(f'[package]\nname = "{name}"\nversion = "0.8.12"\n')
            for lock, names in check.SHIPPING_LOCKS.items():
                target = root / lock
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("".join(
                    f'[[package]]\nname = "{name}"\nversion = "0.8.12"\n' for name in names
                ))
            check.check_release_source_version("v0.8.12", root)
            with self.assertRaisesRegex(RuntimeError, "must declare 0.8.13"):
                check.check_release_source_version("v0.8.13", root)
            helper = root / "helpers/evtx/fuzz/Cargo.lock"
            helper.write_text(helper.read_text().replace("0.8.12", "0.8.11"))
            with self.assertRaisesRegex(RuntimeError, "expected local irmind-evtx 0.8.12"):
                check.check_release_source_version("v0.8.12", root)

    def test_requires_five_matching_candidate_environments(self):
        manifest = {
            "source_commit": HEAD,
            "targets": {
                target: dict.fromkeys(("image_version", "container_image", "toolchain_lock_sha256",
                                       "ubuntu_snapshot", "rustc", "cargo"), "version-1")
                        | {"native": {"compiler": "compiler", "linker": "linker"}}
                for target in check.RELEASE_TARGETS
            },
        }
        check.compare_environments(manifest, copy.deepcopy(manifest), HEAD)
        other = copy.deepcopy(manifest)
        other["targets"]["linux-aarch64"]["image_version"] = "version-2"
        check.compare_environments(manifest, other, HEAD)
        other["targets"]["linux-aarch64"]["container_image"] = "different"
        with self.assertRaisesRegex(ValueError, "linux-aarch64"):
            check.compare_environments(manifest, other, HEAD)
        other["targets"].pop("linux-aarch64")
        with self.assertRaisesRegex(RuntimeError, "all five"):
            check.compare_environments(manifest, other, HEAD)
        with self.assertRaisesRegex(RuntimeError, "exact candidate"):
            check.compare_environments(manifest, manifest, "c" * 40)

    def test_rejects_matrix_run_with_old_base(self):
        matrix = {
            "event": "pull_request",
            "head_sha": HEAD,
            "path": ".github/workflows/ci.yml",
            "pull_requests": [copy.deepcopy(PR)],
        }
        gate = {"details_url": "https://github.com/owner/project/actions/runs/43/job/44"}
        with patch.object(check, "find_check", return_value=gate), patch.object(check, "api", return_value=matrix):
            check.check_matrix(REPO, 12, BASE, HEAD)
            matrix["pull_requests"][0]["base"]["sha"] = "c" * 40
            with self.assertRaisesRegex(RuntimeError, "old event"):
                check.check_matrix(REPO, 12, BASE, HEAD)

    def test_rejects_codeql_alert_and_missing_permission(self):
        alerts = [[{"number": 99, "rule": {"security_severity_level": "high"}}]]
        with patch.object(check, "find_check"), patch.object(check, "api", return_value=alerts):
            with self.assertRaisesRegex(RuntimeError, "99"):
                check.check_codeql(REPO, 12, HEAD)
        with patch.object(check, "find_check"), patch.object(check, "api", side_effect=RuntimeError("HTTP 403")):
            with self.assertRaisesRegex(RuntimeError, "unavailable"):
                check.check_codeql(REPO, 12, HEAD)

    def test_rejects_check_from_wrong_app(self):
        page = {"check_runs": [
            {"name": "CodeQL", "head_sha": HEAD, "app": {"slug": "other-app"},
             "status": "completed", "conclusion": "success"}
        ]}
        with patch.object(check, "api", return_value=[page]):
            with self.assertRaisesRegex(RuntimeError, "exactly one"):
                check.find_check(REPO, HEAD, "CodeQL", "github-advanced-security")


if __name__ == "__main__":
    unittest.main()
