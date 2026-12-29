import json
import re
import unittest

from _paths import REFERENCES, ROOT, SCRIPTS, TESTS

import audit


RETIRED = {"HDR-11"}  # MSK-531: production runs mobile API 0.28.0, which infers the OS from userAgent.
GUIDE_REF = "v0.2.0"  # MSK-545: headless-cmp-client release tag with PR #26 (Android token and staging sections) and PR #27 (MSK-546: retry after ConfigFetchFailed); SDK 1.5.0, API 0.28.0.
SDK_TARGET = "1.6.0"  # test: MSK-662, latest stable native SDK, Android and iOS.
API_TARGET = "0.29.0"  # test: MSK-662, highest version of the production /mobile/changelog.
TARGET_CLAIM = re.compile(r"targets? mobile API \**(\d+\.\d+\.\d+)\**(?:,| and) (?:native )?SDK \**(\d+\.\d+\.\d+)")
TAG = re.compile(r"^v\d+\.\d+\.\d+$")
DOCS_NAMING_THE_TAG = [ROOT / "README.md", ROOT / "skills" / "axeptio-consent-audit" / "SKILL.md",
                      ROOT / "skills" / "axeptio-consent-integrate" / "SKILL.md", REFERENCES / "versions.md"]
GUIDE_LINK = re.compile(r"https://github\.com/axeptio/headless-cmp-client/(?:blob|tree)/([^/\s)#>\"]+)")


def catalogue_ids():
    ids = set()
    for f in REFERENCES.glob("*.md"):
        ids |= set(re.findall(r"^\| ([A-Z0-9]+-\d{2}) \|", f.read_text(), re.M))
    return ids


class CatalogueTest(unittest.TestCase):
    def setUp(self):
        self.checks = json.loads((SCRIPTS / "checks.json").read_text())["checks"]
        self.ids = [c["id"] for c in self.checks]

    def test_ids_unique(self):
        self.assertEqual(len(self.ids), len(set(self.ids)))

    def test_every_scripted_check_is_in_the_reference_catalogue(self):
        self.assertEqual(set(self.ids) - catalogue_ids(), set())

    def test_every_check_has_an_implementation(self):
        self.assertEqual(set(audit.CHECKS), set(self.ids))

    def test_guide_is_pinned_by_release_tag(self):
        # MSK-545: the guide is pinned by its release tag (guide_ref), not by a commit.
        catalogue = json.loads((SCRIPTS / "checks.json").read_text())
        self.assertNotIn("guide_commit", catalogue)
        self.assertEqual(catalogue["guide_ref"], GUIDE_REF)
        self.assertRegex(catalogue["guide_ref"], TAG)

    def test_sections_snapshot_names_the_same_guide_ref(self):
        sections = json.loads((TESTS / "guide-sections.json").read_text())
        self.assertNotIn("guide_commit", sections)
        self.assertEqual(sections["guide_ref"], GUIDE_REF)

    def test_ci_checks_out_the_guide_at_the_tag(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
        self.assertIn(f"ref: {GUIDE_REF}\n", ci)

    def test_docs_name_the_guide_tag(self):
        for f in DOCS_NAMING_THE_TAG:
            text = f.read_text()
            self.assertIn(f"guide tag `{GUIDE_REF}`", text, f.name)
            self.assertNotRegex(text, r"(?i)guide commit", f.name)

    def test_docs_name_the_targeted_api_and_sdk(self):
        for f in DOCS_NAMING_THE_TAG:
            with self.subTest(file=str(f.relative_to(ROOT))):
                self.assertEqual(TARGET_CLAIM.findall(f.read_text()), [(API_TARGET, SDK_TARGET)])

    def test_report_template_names_the_targeted_api(self):
        self.assertIn(f"API target {API_TARGET} ", (REFERENCES / "report-template.md").read_text())

    def test_checks_link_the_guide_on_master(self):
        for c in self.checks:
            self.assertEqual(set(GUIDE_LINK.findall(c["guide"])), {"master"}, c["id"])

    def test_retired_ids_are_not_reused(self):
        self.assertEqual(RETIRED & set(self.ids), set())
        self.assertEqual(RETIRED & catalogue_ids(), set())

    def test_retired_ids_are_recorded_in_the_catalogue(self):
        text = "\n".join(f.read_text() for f in REFERENCES.glob("*.md"))
        for cid in RETIRED:
            self.assertRegex(text, rf"{cid}.*[Rr]etired", cid)

    def test_skills_state_the_android_floor_as_api_26(self):
        skills = ROOT / "skills"
        old_floor = re.compile(r"(?i)minSdk\W*33|(?:Android 13|API (?:level )?33)\W*(?:\([^)]*\)\W*)?(?:or (?:later|higher)|\+|minimum)")
        for f in sorted(p for p in skills.rglob("*") if p.suffix in {".md", ".json"}):
            with self.subTest(file=str(f.relative_to(ROOT))):
                self.assertNotRegex(f.read_text(), old_floor)
        for f in (SCRIPTS / "checks.json", REFERENCES / "versions.md",
                  skills / "axeptio-consent-integrate" / "references" / "platforms.md"):
            with self.subTest(states_floor=f.name):
                self.assertIn("`minSdk 26`", f.read_text())

    def test_and05_links_the_retry_policy_section(self):
        # MSK-546: AND-05 checks the policy of native-android#retry-after-configfetchfailed.
        and05 = next(c for c in self.checks if c["id"] == "AND-05")
        self.assertIn("native-android.md#retry-after-configfetchfailed", and05["guide"])
        row = next(l for l in (REFERENCES / "platform-android-sdk.md").read_text().splitlines() if l.startswith("| AND-05 |"))
        self.assertIn("native-android.md#retry-after-configfetchfailed", row)

    def test_guide_links_point_to_the_guide(self):
        for c in self.checks:
            self.assertIn("github.com/axeptio/headless-cmp-client", c["guide"], c["id"])


class RulesTest(unittest.TestCase):
    """Every section of the native guides maps to a check, or says why none applies."""

    def setUp(self):
        self.sections = json.loads((TESTS / "guide-sections.json").read_text())["sections"]
        self.rules = json.loads((TESTS / "rules.json").read_text())
        self.ids = {c["id"] for c in json.loads((SCRIPTS / "checks.json").read_text())["checks"]}

    def test_every_guide_section_is_mapped(self):
        self.assertEqual([s for s in self.sections if s not in self.rules], [])

    def test_no_mapping_for_unknown_sections(self):
        self.assertEqual([s for s in self.rules if s not in self.sections], [])

    def test_mapped_checks_exist(self):
        for section, target in self.rules.items():
            if isinstance(target, dict):
                self.assertTrue(target.get("none"), section)
                continue
            self.assertTrue(target, section)
            self.assertEqual(set(target) - self.ids, set(), section)

    def test_no_rule_maps_a_retired_check(self):
        mapped = {cid for target in self.rules.values() if isinstance(target, list) for cid in target}
        self.assertEqual(mapped & RETIRED, set())



class KnownIssuesTest(unittest.TestCase):
    TEXT = (REFERENCES / "known-issues.md").read_text()

    def section(self, title):
        part = self.TEXT.split(f"## {title}", 1)[1]
        return part.split("\n## ", 1)[0]

    def test_headless_api_statuses_are_api_versions(self):
        # MSK-531: a /mobile/* fix ships in a mobile API release (0.x), never in an SDK release.
        rows = [r for r in self.section("Headless API").splitlines() if re.match(r"^\| KI-\d", r)]
        self.assertTrue(rows)
        for row in rows:
            status = [c.strip() for c in row.strip("|").split("|")][3]
            self.assertRegex(status, r"^(0\.\d+\.\d+|next|unscheduled)$", row[:12])

    def sdk_rows(self, title):
        rows = [r for r in self.section(title).splitlines() if re.match(r"^\| KI-[AI]\d", r)]
        return [[c.strip() for c in r.strip("|").split("|")] for r in rows]

    def test_sdk_statuses_are_sdk_versions(self):
        for title in ("iOS SDK", "Android SDK"):
            rows = self.sdk_rows(title)
            self.assertTrue(rows)
            for row in rows:
                with self.subTest(id=row[0]):
                    self.assertRegex(row[4], r"^([1-9]\d*\.\d+\.\d+|next|unscheduled)$")

    def test_sdk_1_6_0_fixes_are_listed(self):
        expected = {
            "iOS SDK": {"KI-I11": ("≤ 1.5.0", "no scheme"), "KI-I12": ("≤ 1.5.0", "HealthKit"),
                        "KI-I13": ("1.5.0", "GPP")},
            "Android SDK": {"KI-A10": ("≤ 1.5.0", "cropped"), "KI-A11": ("≤ 1.5.0", "no scheme"),
                            "KI-A12": ("1.5.0", "GPP")},
        }
        for title, issues in expected.items():
            rows = {r[0]: r for r in self.sdk_rows(title) if r[4] == "1.6.0"}
            self.assertEqual(set(rows), set(issues), title)
            for cid, (affects, words) in issues.items():
                with self.subTest(id=cid):
                    self.assertEqual(rows[cid][2], affects)
                    self.assertIn(words, rows[cid][3])

    def test_statuses_match_the_released_code(self):
        # test: MSK-662, SDK rows read in the SDK sources at tags v1.4.1, v1.5.0 and v1.6.0.
        expected = {
            "iOS SDK": {"KI-I04": ("≤ 1.6.0", "unscheduled"), "KI-I05": ("1.4.1–1.6.0", "unscheduled"),
                        "KI-I08": ("1.4.1", "1.5.0"), "KI-I09": ("1.4.1–1.6.0", "unscheduled"),
                        "KI-I10": ("1.4.1", "1.5.0")},
            "Android SDK": {"KI-A05": ("≤ 1.4.1", "1.5.0"), "KI-A08": ("≤ 1.6.0", "unscheduled"),
                            "KI-A09": ("≤ 1.6.0", "unscheduled")},
        }
        for title, issues in expected.items():
            rows = {r[0]: (r[2], r[4]) for r in self.sdk_rows(title)}
            for cid, row in issues.items():
                with self.subTest(id=cid):
                    self.assertEqual(rows[cid], row)

    def test_retired_known_issues_have_no_row(self):
        ids = {r[0] for r in self.sdk_rows("Android SDK")}
        for cid in ("KI-A06", "KI-A07"):
            with self.subTest(id=cid):
                self.assertNotIn(cid, ids)
                self.assertRegex(self.TEXT, rf"{cid}.*retired")

    def test_headless_issues_fixed_in_0_29_0(self):
        rows = {r[2:7]: [c.strip() for c in r.strip("|").split("|")]
                for r in self.section("Headless API").splitlines() if r.startswith("| KI-")}
        for cid in ("KI-02", "KI-08"):
            with self.subTest(id=cid):
                self.assertEqual(rows[cid][3], "0.29.0")
        self.assertIn("production Swagger 0.29.0", rows["KI-02"][4])

    def test_resolution_rule_accepts_the_production_swagger(self):
        rule = next(l for l in self.TEXT.splitlines() if l.startswith("An item counts as fixed"))
        self.assertRegex(rule, r"production Swagger .*no longer shows the defect")

    def test_ki_a08_says_it_was_not_reproduced(self):
        self.assertRegex(self.section("Android SDK"), r"KI-A08 in .*reading the navigation code.*not reproduced on a device")

    def test_sdk_1_6_0_behaviour_changes_are_listed(self):
        self.assertIn("Behaviour changes (not defects) in SDK 1.6.0:", self.TEXT)
        changes = self.TEXT.split("Behaviour changes (not defects) in SDK 1.6.0:", 1)[1].split("Behaviour changes (not defects)", 1)[0]
        for words in ("Toggle all", "permissions step", "38, 46 or 57", "VendorCategory"):
            with self.subTest(change=words):
                self.assertIn(words, changes)

    def test_references_never_name_a_guide_commit(self):
        # MSK-545: the guide is pinned by release tag (guide_ref), not by commit.
        for f in REFERENCES.glob("*.md"):
            self.assertNotRegex(f.read_text(), r"(?i)guide commit", f.name)


if __name__ == "__main__":
    unittest.main()
