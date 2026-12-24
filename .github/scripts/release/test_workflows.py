import pathlib
import re
import unittest

HERE = pathlib.Path(__file__).resolve().parent
WORKFLOWS = {p.name: p.read_text() for p in (HERE.parents[1] / "workflows").glob("*.yml")}
BOT = {name: text for name, text in WORKFLOWS.items() if re.search(r"\bsecrets\b", text)}

UNSAFE_LOG = re.compile(r"set -[a-z]*x|xtrace|bash -[a-z]*x|GIT_TRACE|GIT_CURL_VERBOSE|GH_DEBUG|printenv|toJSON\(")


def jobs(text):
    parts = re.split(r"\n  ([\w-]+):\n", text.split("\njobs:", 1)[1])
    return dict(zip(parts[1::2], parts[2::2]))


PRIVILEGED = {(name, job): body for name, text in WORKFLOWS.items()
              for job, body in jobs(text).items() if re.search(r"\bsecrets\b", body)}


class LogSafety(unittest.TestCase):
    def test_the_pattern_catches_every_way_to_leak(self):
        for line in ("set -x", "set -euxo pipefail", "set -o xtrace", "bash -x a.sh", "export GIT_TRACE=1",
                     "GIT_TRACE_CURL=1 git push", "GIT_CURL_VERBOSE=1", "GH_DEBUG=api", "printenv",
                     "${{ toJSON(secrets) }}"):
            self.assertRegex(line, UNSAFE_LOG)
        self.assertNotRegex("set -euo pipefail", UNSAFE_LOG)

    def test_nothing_traces_commands_or_requests(self):
        scripts = {p.name: p.read_text() for p in HERE.glob("*.sh")}
        self.assertTrue(scripts)
        for name, text in {**scripts, **WORKFLOWS}.items():
            self.assertNotRegex(text, UNSAFE_LOG, name)


class Workflows(unittest.TestCase):
    def test_every_job_that_reads_a_secret_uses_the_release_environment(self):
        self.assertEqual({name for name, _ in PRIVILEGED}, {"create-release-pr.yml", "auto-release.yml"})
        for job, body in PRIVILEGED.items():
            with self.subTest(job=job):
                self.assertRegex("\n" + body, r"\n    environment: release\n")

    def test_no_workflow_runs_privileged_on_outside_events(self):
        for name, text in WORKFLOWS.items():
            self.assertNotRegex(text, r"pull_request_target|workflow_run|issue_comment|secrets: inherit", name)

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
            with self.subTest(name=name):
                found = jobs(text)
                self.assertEqual(list(found), ["gate", "build", "publish"])
                self.assertEqual({job for workflow, job in PRIVILEGED if workflow == name}, {"publish"})
                enabled = "needs.gate.outputs.enabled == 'true'"
                skip = " && needs.build.outputs.skip == 'false'" if name == "create-release-pr.yml" else ""
                conditions = {
                    "gate": (None, "github.ref == 'refs/heads/main'"),
                    "build": ("gate", enabled),
                    "publish": ("[gate, build]", f"github.ref == 'refs/heads/main' && {enabled}{skip}"),
                }
                for job, (needs, condition) in conditions.items():
                    self.assertEqual(re.findall(r"^    needs: (.*)", found[job], re.M), [needs] if needs else [])
                    self.assertEqual(re.findall(r"^    if: (.*)", found[job], re.M), [condition])

    def test_the_job_token_can_only_read(self):
        for name, text in BOT.items():
            self.assertEqual(re.findall(r"permissions:\n((?:  .*\n)+)", text), ["  contents: read\n"], name)

    def test_jobs_without_secrets_never_touch_the_environment_or_a_token(self):
        for name, text in BOT.items():
            for job in ("gate", "build"):
                self.assertNotRegex(jobs(text)[job], r"environment:|_TOKEN|token|vars\.", f"{name} {job}")

    def test_downloaded_tools_run_only_without_secrets(self):
        self.assertIn("install-git-cliff.sh", jobs(BOT["create-release-pr.yml"])["build"])
        for job, body in PRIVILEGED.items():
            self.assertNotRegex(body, r"git-cliff|next-version|write-notes|curl|pip|npm", str(job))

    def test_publish_checks_the_artifact_before_anything_else(self):
        checks = {"create-release-pr.yml": ["load-artifact", "check-source", "create-branch", "apply-changelog"],
                  "auto-release.yml": ["load-artifact", "check-release"]}
        for name, first in checks.items():
            with self.subTest(name=name):
                publish = jobs(BOT[name])["publish"]
                scripts = re.findall(r"run: .*/([a-z-]+)\.sh", publish)
                self.assertEqual(scripts[:len(first)], first)
                self.assertLess(publish.index(first[-1]), publish.index("secrets."))
                self.assertNotIn("needs.build.outputs", publish.split("    steps:")[1])
                self.assertIn("path: ${{ runner.temp }}/release\n", publish)
                self.assertIn("ARTIFACT_DIR: ${{ runner.temp }}/release\n", publish)

    def test_publish_uses_only_known_settings(self):
        names = {"SOURCE_BRANCH", "TARGET_BRANCH", "GNUPGHOME", "ARTIFACT_DIR", "VERSION", "NOTES_FILE", "BRANCH_NAME",
                 "GPG_PRIVATE_KEY", "BOT_EMAIL", "GH_TOKEN", "GIT_AUTH_TOKEN"}
        for (name, job), body in PRIVILEGED.items():
            with self.subTest(name=name, job=job):
                self.assertEqual(re.findall(r"^([^\s#][^:]*):", WORKFLOWS[name], re.M),
                                 ["name", "on", "concurrency", "permissions", "jobs"])
                head, steps = body.split("\n    steps:\n")
                self.assertEqual(re.findall(r"^    (\S[^:]*):", "    " + head.lstrip(), re.M),
                                 ["needs", "if", "runs-on", "environment", "env"])
                self.assertLessEqual(set(re.findall(r"^(?:      - |        )(\S[^:]*):", steps, re.M)),
                                     {"name", "id", "if", "uses", "with", "env", "run"})
                blocks = re.findall(r"^( *)env:(.*)\n((?:\1  .*\n)*)", body, re.M)
                self.assertTrue(blocks)
                for _, inline, block in blocks:
                    self.assertEqual(inline, "")
                    self.assertLessEqual(set(re.findall(r"^\s*([^:]+):", block, re.M)), names)

    def test_publish_never_skips_a_check(self):
        for job, body in PRIVILEGED.items():
            conditional = [step for step in body.split("\n      - ")[1:] if re.search(r"^ +if:", step, re.M)]
            self.assertEqual([re.findall(r"if: (.*)|/([a-z-]+)\.sh", step) for step in conditional],
                             [[("always()", ""), ("", "remove-key")]], job)

    def test_scripts_never_change_the_environment_of_later_steps(self):
        for path in HERE.glob("*.sh"):
            self.assertNotIn("GITHUB_ENV", path.read_text(), path.name)

    def test_the_signing_key_stays_in_memory_and_is_always_removed(self):
        for name, text in BOT.items():
            publish = jobs(text)["publish"]
            self.assertIn("\n      GNUPGHOME: /dev/shm/release-gnupg\n", publish, name)
            self.assertRegex(publish, r"\n        if: always\(\)\n        run: \S+/remove-key\.sh\n$", name)

    def test_the_token_comes_from_the_app_and_covers_this_repository_only(self):
        for job, body in PRIVILEGED.items():
            with self.subTest(job=job):
                step = [s for s in body.split("\n      - ") if "actions/create-github-app-token@" in s]
                self.assertEqual(len(step), 1)
                self.assertIn("\n        id: token\n", step[0])
                self.assertEqual(dict(re.findall(r"^          ([\w-]+): (.*)", step[0], re.M)), {
                    "client-id": "${{ vars.RELEASE_APP_CLIENT_ID }}",
                    "private-key": "${{ secrets.RELEASE_APP_PRIVATE_KEY }}",
                    "repositories": "axeptio-skills",
                    "permission-contents": "write",
                    "permission-pull-requests": "write",
                    "permission-workflows": "write",
                })
                self.assertEqual(set(re.findall(r"\bsecrets\b\S*", body)),
                                 {"secrets.RELEASE_APP_PRIVATE_KEY", "secrets.RELEASE_GPG_PRIVATE_KEY"})

    def test_only_steps_that_authenticate_receive_the_token(self):
        needs = {"create-tag": {"GIT_AUTH_TOKEN"}, "publish-release": {"GH_TOKEN"},
                 "sync-back": {"GH_TOKEN", "GIT_AUTH_TOKEN"}, "publish-pr": {"GH_TOKEN", "GIT_AUTH_TOKEN"}}
        seen = set()
        for job, body in PRIVILEGED.items():
            for step in body.split("\n      - ")[1:]:
                script = re.search(r"/([a-z-]+)\.sh", step)
                name = script[1] if script else None
                with self.subTest(job=job, step=step.splitlines()[0]):
                    self.assertEqual(set(re.findall(r"(\w+_TOKEN): ", step)), needs.get(name, set()))
                    for value in re.findall(r"_TOKEN: (.*)", step):
                        self.assertEqual(value, "${{ steps.token.outputs.token }}")
                    self.assertEqual("steps.token" in step, name in needs)
                if name in needs:
                    seen.add(name)
        self.assertEqual(seen, set(needs))

    def test_secrets_are_set_on_steps_only(self):
        for name, text in BOT.items():
            for line in text.splitlines():
                if "secrets." in line:
                    self.assertGreaterEqual(len(line) - len(line.lstrip()), 10, f"{name}: {line}")

    def test_checkouts_do_not_persist_credentials(self):
        for name, text in WORKFLOWS.items():
            self.assertEqual(text.count("actions/checkout@"), text.count("persist-credentials: false"), name)

    def test_bot_jobs_run_only_reviewed_code(self):
        sha, tools = "${{ github.sha }}", ".github/scripts/release/"
        expected = {
            "create-release-pr.yml": ([("develop", None), (sha, ".automation")], ".automation/" + tools),
            "auto-release.yml": ([(sha, None)], tools),
        }
        for name, (checkouts, prefix) in expected.items():
            for job in ("build", "publish"):
                with self.subTest(name=name, job=job):
                    body, found = jobs(WORKFLOWS[name])[job], []
                    for step in body.split("\n      - ")[1:]:
                        if "actions/checkout@" in step:
                            ref, path = (re.search(rf"\n          {key}: (.*)", step) for key in ("ref", "path"))
                            found.append((ref and ref[1], path and path[1]))
                    self.assertEqual(found, checkouts)
                    runs = re.findall(r"run: (.*)", body)
                    self.assertTrue(runs)
                    for run in runs:
                        self.assertRegex(run, "^" + re.escape(prefix) + r"[a-z-]+\.sh$")
                        self.assertTrue((HERE / run.rsplit("/", 1)[1]).is_file(), run)

    def test_bot_jobs_use_only_actions_from_github(self):
        checkout = "actions/checkout"
        allowed = {"gate": {checkout}, "build": {checkout, "actions/upload-artifact"},
                   "publish": {checkout, "actions/download-artifact", "actions/create-github-app-token"}}
        for name, text in BOT.items():
            for job, body in jobs(text).items():
                self.assertEqual(set(re.findall(r"uses: (\S+)@", body)), allowed[job], f"{name} {job}")

    def test_auto_release_reads_the_commit_that_triggered_it(self):
        self.assertEqual(re.findall(r"\n          ref: (.*)", WORKFLOWS["auto-release.yml"]), ["${{ github.sha }}"] * 2)

    def test_scripts_receive_values_through_env(self):
        for name, text in BOT.items():
            for run in re.findall(r"run: (.*)", text):
                self.assertNotIn("${{", run, name)
                self.assertNotEqual(run, "|", name)


if __name__ == "__main__":
    unittest.main()
