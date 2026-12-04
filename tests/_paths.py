"""Shared paths for the test suite."""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "skills" / "axeptio-consent-audit" / "scripts"
REFERENCES = ROOT / "skills" / "axeptio-consent-audit" / "references"
TESTS = ROOT / "tests"
FIXTURES = TESTS / "fixtures"
EXPECTED = TESTS / "expected"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
