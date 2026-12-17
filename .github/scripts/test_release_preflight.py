import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import release_preflight as check  # noqa: E402

REPO = "owner/project"
BASE = "a" * 40
HEAD = "b" * 40
PR = {"number": 12, "base": {"ref": "main", "sha": BASE}, "head": {"sha": HEAD}}


class ReleasePreflightTest(unittest.TestCase):
    def test_requires_five_matching_candidate_environments(self):
        manifest = {
            "source_commit": HEAD,
            "targets": {target: {"image_version": "version-1"} for target in check.RELEASE_TARGETS},
        }
        check.compare_environments(manifest, copy.deepcopy(manifest), HEAD)
        other = copy.deepcopy(manifest)
        other["targets"]["linux-aarch64"]["image_version"] = "version-2"
        with self.assertRaisesRegex(RuntimeError, "linux-aarch64"):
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
