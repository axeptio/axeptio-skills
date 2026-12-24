import json
import os
import pathlib
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
MANIFEST = ".claude-plugin/marketplace.json"


class BumpVersion(unittest.TestCase):
    def test_changes_only_the_plugin_version_and_stages_it(self):
        before = (HERE.parents[2] / MANIFEST).read_text()
        current = json.loads(before)["plugins"][0]["version"]
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["git", "init", "-q", tmp], check=True)
            path = pathlib.Path(tmp, MANIFEST)
            path.parent.mkdir()
            path.write_text(before)
            subprocess.run(["bash", str(HERE / "bump-version.sh")], cwd=tmp, check=True,
                           env={"PATH": os.environ["PATH"], "VERSION": "v9.8.7"})
            staged = subprocess.run(["git", "diff", "--cached", "--name-only"], cwd=tmp, check=True,
                                    capture_output=True, text=True).stdout.split()
            self.assertEqual(path.read_text(), before.replace(f'"{current}"', '"9.8.7"'))
            self.assertEqual(staged, [MANIFEST])


if __name__ == "__main__":
    unittest.main()
