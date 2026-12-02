import json
import re
import unittest

from _paths import REFERENCES, SCRIPTS, TESTS

import audit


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


if __name__ == "__main__":
    unittest.main()
