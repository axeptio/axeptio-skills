import io
import re
import json
import pathlib
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from _paths import FIXTURES, REFERENCES

import audit
import report

META = {"platforms": ["android"], "flows": ["brands"], "sdk_versions": {"android": "1.5.0"},
        "evidence": {"android": "app/build.gradle.kts:3"}, "latest": {"android": "1.5.0"}, "guide_ref": "v0.2.0"}


def res(cid, outcome="finding", file="a.kt", lines=(3,), evidence="x = 1", sev="HIGH", definition="d1", reason=None):
    return {"id": cid, "outcome": outcome, "file": file if outcome == "finding" else None,
            "lines": list(lines) if outcome == "finding" else [], "evidence": evidence if outcome == "finding" else "",
            "reason": reason, "severity": sev, "check": f"check {cid}", "expected": f"expected {cid}",
            "guide": "[g](https://github.com/axeptio/headless-cmp-client/blob/master/docs/x.md#y)",
            "category": "Authentication" if cid.startswith("AUTH") else "Platform: Android SDK", "def": definition}


def doc(*results):
    return {"meta": META, "results": list(results)}


def rows(text):
    out = {}
    for row in report.parse_rows(text):
        out[row["fp"]] = row
    return out


class ReportTest(unittest.TestCase):
    def run_twice(self, first, second, edit=None):
        t1 = report.render(doc(*first), None, "2026-12-01", "aaa1111", "demo")
        if edit:
            t1 = edit(t1)
        t2 = report.render(doc(*second), t1, "2026-12-02", "bbb2222", "demo")
        return t1, t2

    def test_header_names_the_guide_tag(self):
        text = report.render(doc(res("AUTH-01")), None, "2026-12-01", "aaa1111", "demo")
        self.assertIn("- Guide: headless-cmp-client `v0.2.0`\n", text)
        self.assertNotIn("330e460", text)

    # MSK-593 (#6, thread 4961289063): the template names guide_ref, a release tag, not a commit.
    def test_template_guide_line_names_a_tag(self):
        guide = [l for l in (REFERENCES / "report-template.md").read_text().splitlines() if l.startswith("- Guide:")]
        self.assertEqual(len(guide), 1)
        self.assertIn("headless-cmp-client `<tag>`", guide[0])
        self.assertNotIn("<commit>", guide[0])

    def test_first_run_is_new(self):
        text = report.render(doc(res("AUTH-02"), res("AND-02", file="b.kt")), None, "2026-12-01", "aaa1111", "demo")
        r = rows(text)
        self.assertEqual(r["AUTH-02:a.kt"]["status"], "NEW")
        self.assertEqual(r["AUTH-02:a.kt"]["fid"], "AUTH-02-1")
        self.assertIn("## Progress", text)
        self.assertIn("| 2026-12-01 | aaa1111 | 0       | 2    | 0      | 0   | 0     | 2   | 0        | 0       |", text)

    def test_still_found_is_open_with_refreshed_lines(self):
        _, t2 = self.run_twice([res("AUTH-02")], [res("AUTH-02", lines=(8, 9))])
        r = rows(t2)["AUTH-02:a.kt"]
        self.assertEqual((r["status"], r["first"], r["last"], r["location"]), ("OPEN", "2026-12-01", "2026-12-02", "a.kt:8, 9"))

    def test_gone_with_same_definition_is_fixed(self):
        _, t2 = self.run_twice([res("AUTH-02")], [res("AUTH-02", outcome="pass")])
        r = rows(t2)["AUTH-02:a.kt"]
        self.assertEqual((r["status"], r["last"], r["location"]), ("FIXED", "2026-12-01", "a.kt:3"))

    def test_gone_with_changed_definition_is_retired(self):
        _, t2 = self.run_twice([res("AUTH-02")], [res("AUTH-02", outcome="pass", definition="d2")])
        self.assertEqual(rows(t2)["AUTH-02:a.kt"]["status"], "RETIRED")

    def test_gone_because_now_not_applicable_is_retired(self):
        _, t2 = self.run_twice([res("AUTH-02")], [res("AUTH-02", outcome="na", reason="flow-tcf")])
        self.assertEqual(rows(t2)["AUTH-02:a.kt"]["status"], "RETIRED")

    def test_check_no_longer_run_is_retired(self):
        _, t2 = self.run_twice([res("AUTH-02")], [res("AND-02", outcome="pass")])
        self.assertEqual(rows(t2)["AUTH-02:a.kt"]["status"], "RETIRED")

    def test_fixed_then_found_is_reopened_then_open(self):
        t1 = report.render(doc(res("AUTH-02")), None, "2026-12-01", "a", "demo")
        t2 = report.render(doc(res("AUTH-02", outcome="pass")), t1, "2026-12-02", "b", "demo")
        t3 = report.render(doc(res("AUTH-02")), t2, "2026-12-03", "c", "demo")
        t4 = report.render(doc(res("AUTH-02")), t3, "2026-12-04", "d", "demo")
        self.assertEqual(rows(t3)["AUTH-02:a.kt"]["status"], "REOPENED")
        self.assertEqual(rows(t4)["AUTH-02:a.kt"]["status"], "OPEN")
        self.assertEqual(rows(t4)["AUTH-02:a.kt"]["fid"], "AUTH-02-1")

    def test_accepted_is_kept_and_counted_out(self):
        accept = lambda t: re.sub(r"\| NEW +\|", "| ACCEPTED: vendor SDK absent |", t, count=1)
        _, t2 = self.run_twice([res("AUTH-02")], [res("AUTH-02", lines=(5,))], edit=accept)
        r = rows(t2)["AUTH-02:a.kt"]
        self.assertEqual((r["status"], r["location"]), ("ACCEPTED: vendor SDK absent", "a.kt:5"))
        self.assertIn("| 2026-12-02 | bbb2222 | 0       | 0    | 0      | 0   | 0     | 0   | 0        | 0       |", t2)
        _, t3 = self.run_twice([res("AUTH-02")], [res("AUTH-02", outcome="pass")], edit=accept)
        self.assertEqual(rows(t3)["AUTH-02:a.kt"]["status"], "FIXED")

    def test_new_file_gets_next_number(self):
        _, t2 = self.run_twice([res("AUTH-02")], [res("AUTH-02"), res("AUTH-02", file="z.kt")])
        self.assertEqual(rows(t2)["AUTH-02:z.kt"]["fid"], "AUTH-02-2")

    def test_check_degraded_to_manual_keeps_the_row(self):
        _, t2 = self.run_twice([res("VER-01")], [res("VER-01", outcome="manual")])
        r = rows(t2)["VER-01:a.kt"]
        self.assertEqual((r["status"], r["last"]), ("NEW", "2026-12-01"))

    def test_result_without_def_hashes_its_wording(self):
        first = res("BRD-03")
        del first["def"]
        changed = res("BRD-03", outcome="pass")
        del changed["def"]
        changed["expected"] = "new rule"
        _, t2 = self.run_twice([first], [changed])
        self.assertEqual(rows(t2)["BRD-03:a.kt"]["status"], "RETIRED")
        same = res("BRD-03", outcome="pass")
        del same["def"]
        _, t3 = self.run_twice([first], [same])
        self.assertEqual(rows(t3)["BRD-03:a.kt"]["status"], "FIXED")

    def test_rows_without_def_still_parse(self):
        old = ("| AUTH-02-1 <!-- fp: AUTH-02:a.kt --> | c | HIGH | OPEN | a.kt:3 | `x` | e | g | 2026-11-01 | 2026-11-01 |\n")
        text = report.render(doc(res("AUTH-02")), old, "2026-12-02", "b", "demo")
        r = rows(text)["AUTH-02:a.kt"]
        self.assertEqual((r["fid"], r["status"], r["first"]), ("AUTH-02-1", "OPEN", "2026-11-01"))

    def test_old_nine_column_progress_rows_are_padded(self):
        old = ("## Progress\n\n| Run date | Commit | BLOCKER | HIGH | MEDIUM | LOW | Fixed | New | Reopened |\n"
               "| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n| 2026-11-01 | aaa1111 | 1 | 0 | 0 | 0 | 0 | 1 | 0 |\n\n## Info\n")
        text = report.render(doc(res("AUTH-02")), old, "2026-12-02", "bbb2222", "demo")
        self.assertIn("| 2026-11-01 | aaa1111 | 1       | 0    | 0      | 0   | 0     | 1   | 0        | 0       |", text)

    def test_manual_tick_survives_evidence_change(self):
        tick = lambda t: t.replace("- [ ] AUTH-03", "- [x] AUTH-03", 1)
        t1, t2 = self.run_twice([res("AUTH-03", outcome="manual")], [res("AUTH-03", outcome="manual")], edit=tick)
        moved = res("AUTH-03", outcome="manual")
        moved["evidence"] = "see App.js:120"
        t3 = report.render(doc(moved), t2, "2026-12-03", "c", "demo")
        self.assertIn("- [x] AUTH-03", t3)

    def test_emitted_severity_change_is_not_a_rule_change(self):
        first = res("STO-02", sev="HIGH")
        del first["def"]
        later = res("STO-02", outcome="pass", sev="MEDIUM")
        del later["def"]
        _, t2 = self.run_twice([first], [later])
        self.assertEqual(rows(t2)["STO-02:a.kt"]["status"], "FIXED")

    def test_cli_rejects_results_without_list(self):
        with tempfile.TemporaryDirectory() as d:
            src = pathlib.Path(d) / "r.json"
            src.write_text(json.dumps({"error": "no Axeptio native SDK found"}))
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = report.main(["--results", str(src), "--out", str(pathlib.Path(d) / "o.md"),
                                    "--date", "2026-12-01", "--commit", "a", "--repo", "demo"])
            self.assertEqual(code, 2)
            self.assertIn("results", buf.getvalue())

    def test_progress_rows_accumulate(self):
        _, t2 = self.run_twice([res("AUTH-02")], [res("AUTH-02", outcome="pass")])
        self.assertIn("| 2026-12-01 | aaa1111 |", t2)
        self.assertIn("| 2026-12-02 | bbb2222 | 0       | 0    | 0      | 0   | 1     | 0   | 0        | 0       |", t2)

    def test_manual_ticks_are_kept(self):
        tick = lambda t: t.replace("- [ ] FLOW-06", "- [x] FLOW-06", 1)
        first = [res("FLOW-06", outcome="manual")]
        t1, t2 = self.run_twice(first, first, edit=tick)
        self.assertIn("- [x] FLOW-06", t2)
        self.assertNotIn("- [ ] FLOW-06", t2)

    def test_na_and_info_sections(self):
        text = report.render(doc(res("AND-08", outcome="na", reason="flow-brands"), res("VER-06", outcome="info")),
                             None, "2026-12-01", "a", "demo")
        self.assertIn("| AND-08 | flow-brands |", text)
        self.assertIn("## Info", text)
        self.assertIn("VER-06", text.split("## Info", 1)[1])

    def test_pipes_are_escaped(self):
        text = report.render(doc(res("AUTH-02", evidence="a || b")), None, "2026-12-01", "a", "demo")
        self.assertIn("a \\|\\| b", text)
        self.assertEqual(rows(text)["AUTH-02:a.kt"]["evidence"], "`a \\|\\| b`")

    def test_empty_category_says_no_findings(self):
        text = report.render(doc(res("AUTH-02", outcome="pass")), None, "2026-12-01", "a", "demo")
        self.assertIn("## Authentication\n\nNo findings.", text)

    def test_end_to_end_on_fixture(self):
        scan = audit.scan(FIXTURES / "android-violating", {"android": "1.5.0"})
        text = report.render(scan, None, "2026-12-01", "a", "demo")
        self.assertNotIn("DEMO-BEARER", text)
        again = report.render(scan, text, "2026-12-02", "b", "demo")
        self.assertTrue(all(r["status"] == "OPEN" for r in rows(again).values()))

    def test_auth04_test_source_set_finding_is_retired_after_rule_change(self):
        rel = "app/src/testDebug/kotlin/EnvTest.kt"
        with mock.patch.dict(audit.REVISION, {}, clear=True):
            before = audit.definition("AUTH-04")
        t1 = report.render(doc(res("AUTH-04", file=rel, definition=before)), None, "2026-12-01", "a", "demo")
        with tempfile.TemporaryDirectory() as d:
            for name, text in {
                "app/build.gradle.kts": 'dependencies { implementation("io.axeptio:sdk:1.5.0") }\n',
                rel: "import io.axeptio.sdk.AxeptioSDK\nval e = AxeptioEnvironment.Staging\n",
            }.items():
                p = pathlib.Path(d) / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text)
            scan = audit.scan(d, {"android": "1.5.0"})
        t2 = report.render(scan, t1, "2026-12-02", "b", "demo")
        self.assertEqual(rows(t2)[f"AUTH-04:{rel}"]["status"], "RETIRED")

    def test_cli_writes_file(self):
        with tempfile.TemporaryDirectory() as d:
            src = pathlib.Path(d) / "r.json"
            out = pathlib.Path(d) / "axeptio-consent-audit.md"
            src.write_text(json.dumps(doc(res("AUTH-02"))))
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = report.main(["--results", str(src), "--out", str(out), "--date", "2026-12-01", "--commit", "a", "--repo", "demo"])
            self.assertEqual(code, 0)
            self.assertIn("AUTH-02-1", out.read_text())
            summary = json.loads(buf.getvalue())
            self.assertEqual(summary["open"], {"BLOCKER": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0})
            self.assertEqual(summary["new"], ["AUTH-02-1"])
            with redirect_stdout(io.StringIO()):
                report.main(["--results", str(src), "--out", str(out), "--date", "2026-12-02", "--commit", "b", "--repo", "demo"])
            self.assertEqual(rows(out.read_text())["AUTH-02:a.kt"]["status"], "OPEN")


if __name__ == "__main__":
    unittest.main()
