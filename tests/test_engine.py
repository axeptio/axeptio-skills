import io
import json
import pathlib
import tempfile
import unittest
from contextlib import redirect_stdout

from _paths import EXPECTED, FIXTURES

import audit

LATEST = {"android": "1.4.1", "ios": "1.4.1"}
FAKE = "FAKE-DEMO-BEARER-not-a-real-one"


def outcomes(result):
    seen = {}
    for r in result["results"]:
        if r["outcome"] == "finding":
            value = f"finding:{r['file']}"
        elif r["outcome"] == "na":
            value = f"na:{r['reason']}"
        else:
            value = r["outcome"]
        seen.setdefault(r["id"], []).append(value)
    return {k: sorted(v) if len(v) > 1 else v[0] for k, v in seen.items()}


def write(root, files):
    for rel, text in files.items():
        p = pathlib.Path(root) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


class FixtureTest(unittest.TestCase):
    def test_fixtures_match_expected(self):
        for exp in sorted(EXPECTED.glob("*.json")):
            with self.subTest(fixture=exp.stem):
                got = outcomes(audit.scan(FIXTURES / exp.stem, LATEST))
                self.assertEqual(got, json.loads(exp.read_text()))

    def test_scan_is_deterministic(self):
        for fx in ("android-violating", "ios-violating"):
            a = json.dumps(audit.scan(FIXTURES / fx, LATEST), sort_keys=True)
            b = json.dumps(audit.scan(FIXTURES / fx, LATEST), sort_keys=True)
            self.assertEqual(a, b)

    def test_token_never_in_output(self):
        for fx in ("android-violating", "ios-violating"):
            text = json.dumps(audit.scan(FIXTURES / fx, LATEST))
            self.assertNotIn(FAKE, text)
            self.assertNotIn("DEMO-BEARER", text)

    def test_findings_carry_lines_and_catalogue_fields(self):
        res = audit.scan(FIXTURES / "android-violating", LATEST)
        for r in res["results"]:
            if r["outcome"] == "finding":
                self.assertTrue(r["lines"], r["id"])
                self.assertTrue(all(isinstance(n, int) and n > 0 for n in r["lines"]))
                for key in ("severity", "check", "expected", "guide", "category", "def"):
                    self.assertTrue(r[key], (r["id"], key))

    def test_detection_meta(self):
        res = audit.scan(FIXTURES / "ios-compliant", LATEST)
        self.assertEqual(res["meta"]["platforms"], ["ios"])
        self.assertEqual(res["meta"]["flows"], ["brands"])
        self.assertEqual(res["meta"]["sdk_versions"], {"ios": "1.4.1"})
        self.assertTrue(res["meta"]["evidence"]["ios"])


class SnippetTest(unittest.TestCase):
    def scan(self, files, latest=LATEST):
        with tempfile.TemporaryDirectory() as d:
            write(d, files)
            return outcomes(audit.scan(d, latest))

    def test_no_sdk_raises(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {"main.py": "print('hi')\n"})
            with self.assertRaises(audit.NoSdkError):
                audit.scan(d, LATEST)

    def test_tcf_flow_makes_tc_string_checks_manual(self):
        got = self.scan({
            "app/build.gradle.kts": 'dependencies { implementation("io.axeptio:sdk:1.4.1") }\n',
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\nval s = AxeptioService.Publisher\nAxeptioSDK.getTcfTcString { }\n",
        })
        self.assertEqual(got["AND-08"], "manual")
        self.assertEqual(got["AND-07"], "na:flow-tcf")

    def test_ios_tcf_and_no_firebase(self):
        got = self.scan({
            "Package.resolved": '{"pins":[{"identity":"native-ios-sdk","state":{"version":"1.4.1"}}]}',
            "App/A.swift": "import AxeptioSDK\nlet c = LocalConfigurationModel(cookiesConfiguration: .flowType(.tcf))\n",
        })
        self.assertEqual(got["IOS-09"], "manual")
        self.assertEqual(got["IOS-08"], "na:flow-tcf")

    def test_brands_without_firebase_is_na(self):
        got = self.scan({
            "app/build.gradle.kts": 'dependencies { implementation("io.axeptio:sdk:1.4.1") }\n',
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\n",
        })
        self.assertEqual(got["AND-07"], "na:no-google-sdk")
        self.assertEqual(got["AND-06"], "na:no-sign-out")
        self.assertEqual(got["AND-09"], "na:no-webview")
        self.assertEqual(got["WV-01"], "na:no-webview")

    def test_webview_without_axeptio_token_is_manual(self):
        got = self.scan({
            "app/build.gradle.kts": 'dependencies { implementation("io.axeptio:sdk:1.4.1") }\n',
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\nimport android.webkit.WebView\nfun f(w: WebView) = w.loadUrl(\"https://x\")\n",
        })
        self.assertEqual(got["AND-09"], "manual")
        self.assertEqual(got["WV-01"], "na:no-axeptio-token")

    def test_major_behind_is_high(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {
                "app/build.gradle.kts": 'dependencies { implementation("io.axeptio:sdk:0.9.0") }\n',
                "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\n",
            })
            res = audit.scan(d, LATEST)
        ver = [r for r in res["results"] if r["id"] == "VER-01"][0]
        self.assertEqual((ver["outcome"], ver["severity"]), ("finding", "HIGH"))

    def test_minor_behind_is_medium_and_offline_is_manual(self):
        files = {
            "app/build.gradle.kts": 'dependencies { implementation("io.axeptio:sdk:1.3.0") }\n',
            "app/src/App.kt": "import io.axeptio.sdk.AxeptioSDK\n",
        }
        with tempfile.TemporaryDirectory() as d:
            write(d, files)
            res = audit.scan(d, LATEST)
            off = outcomes(audit.scan(d, {}))
        ver = [r for r in res["results"] if r["id"] == "VER-01"][0]
        self.assertEqual(ver["severity"], "MEDIUM")
        self.assertEqual(off["VER-01"], "manual")

    def test_ios_toolchain_below_minimum(self):
        got = self.scan({
            "Package.swift": '// swift-tools-version:5.7\nlet p = Package(platforms: [.iOS(.v16)], dependencies: [.package(url: "https://github.com/axeptio/native-ios-sdk.git", from: "1.4.1")])\n',
            "Sources/A.swift": "import AxeptioSDK\n",
        })
        self.assertEqual(got["VER-03"], "finding:Package.swift")
        self.assertEqual(got["VER-01"], "pass")

    def test_ios_branch_requirement_is_floating(self):
        got = self.scan({
            "Package.resolved": '{"pins":[{"identity":"native-ios-sdk",\n"state":{"branch":"master","revision":"abc"}}]}',
            "App/A.swift": "import AxeptioSDK\n",
        })
        self.assertEqual(got["VER-02"], "finding:Package.resolved")
        self.assertEqual(got["VER-01"], "manual")

    def test_version_compare(self):
        self.assertEqual(audit.parse_version("v1.4.1"), (1, 4, 1))
        self.assertEqual(audit.parse_version("1.4"), (1, 4, 0))
        self.assertIsNone(audit.parse_version("1.+"))
        self.assertIsNone(audit.parse_version(None))

    def test_mask(self):
        self.assertEqual(audit.mask("abcdefgh"), "abcd…")
        self.assertEqual(audit.mask("ab"), "…")


class CliTest(unittest.TestCase):
    def test_cli_prints_json(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = audit.main([str(FIXTURES / "ios-compliant"), "--latest-ios", "1.4.1", "--latest-android", "1.4.1"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(buf.getvalue())["meta"]["platforms"], ["ios"])

    def test_cli_no_sdk_exit_code(self):
        with tempfile.TemporaryDirectory() as d:
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = audit.main([d])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
