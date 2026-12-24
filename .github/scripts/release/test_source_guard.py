import os
import pathlib
import subprocess
import textwrap
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
GUARD = ROOT / ".github/workflows/main-source-guard.yml"
REPO = "axeptio/axeptio-skills"


def guard(head, repo=REPO):
    script = textwrap.dedent(GUARD.read_text().split("run: |\n", 1)[1])
    env = {"PATH": os.environ["PATH"], "HEAD": head, "HEAD_REPO": repo}
    return subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True).returncode


class SourceGuard(unittest.TestCase):
    def test_accepts_allowed_branches(self):
        for head in ("develop", "hotfix/urgent", "release/2026-12-28"):
            with self.subTest(head=head):
                self.assertEqual(guard(head), 0)

    def test_rejects_other_branches(self):
        for head in ("release/", "release/next", "release/2026-12-2", "release/2026-12-28-b",
                     "x/release/2026-12-28", "hotfix/", "feat/x", "develop2"):
            with self.subTest(head=head):
                self.assertEqual(guard(head), 1)

    def test_rejects_forks(self):
        for head in ("develop", "hotfix/urgent", "release/2026-12-28"):
            with self.subTest(head=head):
                self.assertEqual(guard(head, "someone/axeptio-skills"), 1)


if __name__ == "__main__":
    unittest.main()
