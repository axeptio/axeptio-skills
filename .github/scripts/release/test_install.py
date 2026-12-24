import json
import re
import shutil
import unittest

from test_release import ROOT, Repo


class Install(Repo):
    def setUp(self):
        super().setUp()
        self.notes = self.tmp / "notes.md"
        self.version = "v" + re.search(r"^## \[(.+?)\]", (ROOT / "CHANGELOG.md").read_text(), re.M)[1]
        self.released = self.git("rev-parse", "HEAD")
        shutil.copy(ROOT / "CHANGELOG.md", self.work)
        (self.work / ".github").mkdir()
        (self.work / ".github/release-accepted-tags").write_text(f"{self.version} {self.released}\n")
        self.commit("ci(release): add the release automation")
        self.merge = self.merge_to_main()

    def auto_release(self):
        version = self.run_script("resolve-version.sh", NOTES_FILE=str(self.notes))["version"]
        self.run_script("create-tag.sh", VERSION=version)
        self.run_script("publish-release.sh", VERSION=version, NOTES_FILE=str(self.notes))
        self.run_script("sync-back.sh", VERSION=version)
        return version

    def test_without_a_tag_the_bot_tags_the_install_merge(self):
        version = self.auto_release()
        self.assertEqual(self.remote(f"refs/tags/{version}^{{}}"), self.merge)
        self.assertEqual(len(self.calls("release", "create")), 1)
        self.assertEqual(len(self.calls("pr", "create")), 1)

    def test_an_existing_tag_and_release_are_kept(self):
        self.git("tag", "-a", self.version, "-m", "by hand", self.released)
        self.git("push", "-q", "origin", self.version)
        (self.state / "releases").write_text(self.version)
        self.auto_release()
        self.assertEqual(self.remote(f"refs/tags/{self.version}^{{}}"), self.released)
        self.assertEqual(self.calls("release", "create"), [])
        self.assertEqual(len(self.calls("pr", "create")), 1)

    def test_an_existing_tag_gets_its_missing_release(self):
        self.git("tag", "-a", self.version, "-m", "by hand", self.released)
        self.git("push", "-q", "origin", self.version)
        self.auto_release()
        self.assertEqual(self.remote(f"refs/tags/{self.version}^{{}}"), self.released)
        self.assertEqual(len(self.calls("release", "create")), 1)


class Changelog(Repo):
    def test_the_top_section_matches_the_manifest(self):
        versions = re.findall(r"^## \[(.+?)\]", (ROOT / "CHANGELOG.md").read_text(), re.M)
        manifest = json.loads((ROOT / ".claude-plugin/marketplace.json").read_text())
        self.assertEqual(versions[0], manifest["plugins"][0]["version"])
        self.assertEqual(versions[-2:], ["1.6.0", "1.5.0"])


class AcceptedTags(unittest.TestCase):
    def test_only_the_hand_made_tag_is_accepted(self):
        self.assertEqual((ROOT / ".github/release-accepted-tags").read_text(),
                         "v1.6.0 0965959c4b0593c77913005f15fd3e96983a75a1\n")
