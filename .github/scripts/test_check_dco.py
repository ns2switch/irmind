"""Exercise DCO remediations against real Git history."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CHECKER = Path(__file__).with_name("check_dco.py").resolve()
ALICE = ("Alice", "alice@example.test")
BOB = ("Bob", "bob@example.test")


class CheckDcoTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name)
        self.git("init", "--quiet")
        self.git("config", "user.name", ALICE[0])
        self.git("config", "user.email", ALICE[1])
        self.root = self.commit(ALICE, signed=True)

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo, text=True).strip()

    def commit(self, author, *, signed):
        name, email = author
        args = ["-m", "DCO fixture"]
        if signed:
            args += ["-m", f"Signed-off-by: {name} <{email}>"]
        self.git("-c", f"user.name={name}", "-c", f"user.email={email}",
                 "commit", "--quiet", "--allow-empty", *args)
        return self.git("rev-parse", "HEAD")

    def declaration(self, target, declarant=ALICE):
        file = self.repo / ".github/dco-remediations.txt"
        file.parent.mkdir(exist_ok=True)
        name, email = declarant
        file.write_text(
            f"I, {name} <{email}>, hereby add my Signed-off-by to these commits: {target}\n",
            encoding="utf-8",
        )
        self.git("add", str(file))

    def make_base(self, target, *, declarant=ALICE, author=ALICE, signed=True):
        self.git("checkout", "--quiet", "--detach", self.root)
        self.declaration(target, declarant)
        return self.commit(author, signed=signed)

    def check(self, base, head, *, status):
        result = subprocess.run(
            [sys.executable, "-B", str(CHECKER)],
            cwd=self.repo, text=True, capture_output=True,
            env={**os.environ, "BASE_SHA": base, "HEAD_SHA": head},
        )
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        return result

    def test_signed_author(self):
        self.check(self.root, self.commit(ALICE, signed=True), status=0)

    def test_unsigned_without_remediation(self):
        head = self.commit(ALICE, signed=False)
        self.assertIn(head[:12], self.check(self.root, head, status=1).stderr)

    def test_signed_remediation_from_same_author_in_base(self):
        head = self.commit(ALICE, signed=False)
        base = self.make_base(head)
        self.assertIn(f"remediated {head}", self.check(base, head, status=0).stdout)

    def test_signed_remediation_from_different_author(self):
        head = self.commit(ALICE, signed=False)
        self.check(self.make_base(head, declarant=BOB, author=BOB), head, status=1)

    def test_declaration_only_in_head(self):
        unsigned = self.commit(ALICE, signed=False)
        self.declaration(unsigned)
        head = self.commit(ALICE, signed=True)
        self.check(self.root, head, status=1)

    def test_abbreviated_sha(self):
        head = self.commit(ALICE, signed=False)
        self.check(self.make_base(head[:12]), head, status=1)

    def test_unsigned_introduction(self):
        head = self.commit(ALICE, signed=False)
        self.check(self.make_base(head, signed=False), head, status=1)

    def test_introducer_must_be_the_declarant(self):
        head = self.commit(ALICE, signed=False)
        self.check(self.make_base(head, author=BOB), head, status=1)


if __name__ == "__main__":
    unittest.main()
