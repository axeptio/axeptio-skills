import pathlib
import re
import unittest

WORKFLOWS = {p.name: p.read_text() for p in (pathlib.Path(__file__).resolve().parents[2] / "workflows").glob("*.yml")}
BOT = {name: text for name, text in WORKFLOWS.items() if "secrets.BOT_" in text}


class Workflows(unittest.TestCase):
    def test_the_release_workflows_exist(self):
        self.assertEqual(set(BOT), {"create-release-pr.yml", "auto-release.yml"})

    def test_nothing_comes_from_the_internal_repository(self):
        for name, text in WORKFLOWS.items():
            self.assertNotIn("tech-scripts", text, name)

    def test_actions_are_pinned_by_sha(self):
        for name, text in WORKFLOWS.items():
            for ref in re.findall(r"uses: (\S+)", text):
                self.assertRegex(ref, r"@[0-9a-f]{40}$", name)

    def test_secrets_never_meet_a_pull_request_event(self):
        for name, text in WORKFLOWS.items():
            if "secrets." in text:
                self.assertNotIn("pull_request", text, name)

    def test_bot_workflows_run_only_on_the_production_branch(self):
        for name, text in BOT.items():
            self.assertRegex(text, r"\n  gate:\n(?:    .*\n)*?    if: github\.ref == 'refs/heads/(main|master)'\n", name)
            self.assertEqual(len(re.findall(r"\n    needs: gate\n", text)), 1, name)

    def test_secrets_are_set_on_steps_only(self):
        for name, text in BOT.items():
            for line in text.splitlines():
                if "secrets." in line:
                    self.assertGreaterEqual(len(line) - len(line.lstrip()), 10, f"{name}: {line}")

    def test_checkouts_do_not_persist_credentials(self):
        for name, text in BOT.items():
            self.assertEqual(text.count("actions/checkout@"), text.count("persist-credentials: false"), name)

    def test_bot_jobs_run_only_reviewed_code(self):
        sha, tools = "${{ github.sha }}", ".github/scripts/release/"
        expected = {
            "create-release-pr.yml": ([("develop", None), (sha, ".automation")], ".automation/" + tools),
            "auto-release.yml": ([(sha, None)], tools),
        }
        for name, (checkouts, prefix) in expected.items():
            with self.subTest(name=name):
                job = re.split(r"\n    needs: gate\n", WORKFLOWS[name])[1]
                found = []
                for step in job.split("\n      - ")[1:]:
                    if "actions/checkout@" in step:
                        ref, path = (re.search(rf"\n          {key}: (.*)", step) for key in ("ref", "path"))
                        found.append((ref and ref[1], path and path[1]))
                self.assertEqual(found, checkouts)
                runs = re.findall(r"run: (.*)", job)
                self.assertTrue(runs)
                for run in runs:
                    self.assertRegex(run, "^" + re.escape(prefix) + r"[a-z-]+\.sh$")

    def test_bot_jobs_use_no_action_that_downloads_unverified_tools(self):
        for name, text in BOT.items():
            self.assertEqual(set(re.findall(r"uses: (\S+)@", text)),
                             {"actions/checkout", "crazy-max/ghaction-import-gpg"}, name)

    def test_auto_release_reads_the_commit_that_triggered_it(self):
        self.assertEqual(re.findall(r"\n          ref: (.*)", WORKFLOWS["auto-release.yml"]), ["${{ github.sha }}"])

    def test_scripts_receive_values_through_env(self):
        for name, text in BOT.items():
            for run in re.findall(r"run: (.*)", text):
                self.assertNotIn("${{", run, name)
                self.assertNotEqual(run, "|", name)


if __name__ == "__main__":
    unittest.main()
