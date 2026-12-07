"""Tests for .github/scripts/check_links.py: guide links must resolve and name the pinned guide_ref."""
import importlib.util
import io
import json
import pathlib
import tempfile
import unittest
from contextlib import redirect_stdout

from _paths import ROOT, SCRIPTS

spec = importlib.util.spec_from_file_location("check_links", ROOT / ".github" / "scripts" / "check_links.py")
check_links = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_links)

BASE = "https://github.com/axeptio/headless-cmp-client"
REF = json.loads((SCRIPTS / "checks.json").read_text())["guide_ref"]


class CheckLinksTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        self.guide = root / "guide"
        (self.guide / "docs" / "guides").mkdir(parents=True)
        (self.guide / "docs" / "guides" / "native-ios.md").write_text("# iOS\n\n## Install\n")
        self.skill = root / "SKILL.md"

    def tearDown(self):
        self.tmp.cleanup()

    def broken(self, text):
        self.skill.write_text(text)
        return check_links.check([self.skill], self.guide, REF, self.skill.parent)

    def test_guide_ref_comes_from_checks_json(self):
        self.assertEqual(check_links.guide_ref(), REF)

    def test_link_at_guide_ref_resolves(self):
        self.assertEqual(self.broken(f"[i]({BASE}/blob/{REF}/docs/guides/native-ios.md#install)\n"
                                     f"[t]({BASE}/tree/{REF}/docs)\n"), [])

    def test_missing_anchor_at_guide_ref_fails(self):
        self.assertEqual(len(self.broken(f"[i]({BASE}/blob/{REF}/docs/guides/native-ios.md#nope)\n")), 1)

    def test_blob_master_link_fails(self):
        out = self.broken(f"[i]({BASE}/blob/master/docs/guides/native-ios.md#install)\n")
        self.assertEqual(len(out), 1)
        self.assertIn("master", out[0])

    def test_tree_master_link_fails(self):
        self.assertEqual(len(self.broken(f"[t]({BASE}/tree/master/docs)\n")), 1)

    def test_link_to_another_ref_fails(self):
        for ref in ("v0.1.0", "62ed809", "main"):
            with self.subTest(ref=ref):
                out = self.broken(f"[i]({BASE}/blob/{ref}/docs/guides/native-ios.md#install)\n")
                self.assertEqual(len(out), 1)
                self.assertIn(ref, out[0])

    def test_main_fails_on_a_wrong_ref_in_the_repo_files(self):
        original = check_links.ROOT
        try:
            check_links.ROOT = pathlib.Path(self.tmp.name)
            (check_links.ROOT / "skills").mkdir()
            (check_links.ROOT / "skills" / "x.md").write_text(f"[i]({BASE}/blob/master/docs/guides/native-ios.md)\n")
            (check_links.ROOT / "README.md").write_text("no links\n")
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(check_links.main([str(self.guide)]), 1)
            self.assertIn("links ref master", out.getvalue())
            (check_links.ROOT / "skills" / "x.md").write_text(f"[i]({BASE}/blob/{REF}/docs/guides/native-ios.md)\n")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(check_links.main([str(self.guide)]), 0)
        finally:
            check_links.ROOT = original


if __name__ == "__main__":
    unittest.main()
