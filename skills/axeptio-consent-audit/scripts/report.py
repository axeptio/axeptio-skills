#!/usr/bin/env python3
"""Write or update axeptio-consent-audit.md from audit results.

Merges the results of this run with the previous report: stable finding IDs,
statuses NEW / OPEN / FIXED / REOPENED / RETIRED / ACCEPTED, one Progress row
per run, ticked manual items kept. Prints a JSON summary for the chat.

Usage: report.py --results r.json --out axeptio-consent-audit.md --date YYYY-MM-DD
                 --commit SHA --repo NAME [--notes notes.json]
notes.json (optional): {"header": [...], "guide_gaps": [...],
                        "known_issues": [{"id", "applies", "status"}]}
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys

SEVERITIES = ("BLOCKER", "HIGH", "MEDIUM", "LOW")
OPEN = ("NEW", "OPEN", "REOPENED")
CATEGORY_ORDER = [
    "Versions", "Authentication", "Headers", "Consent flow — common", "Consent flow — Brands",
    "Consent flow — TCF", "Events", "Consent and cookie storage", "Accessibility",
    "Platform: Android SDK", "Platform: iOS SDK", "Platform: headless native", "Platform: React Native",
    "Platform: headless other", "WebView",
]
PREFIX = {"VER": "Versions", "AUTH": "Authentication", "HDR": "Headers", "FLOW": "Consent flow — common",
          "BRD": "Consent flow — Brands", "TCF": "Consent flow — TCF", "EVT": "Events",
          "STO": "Consent and cookie storage", "A11Y": "Accessibility", "AND": "Platform: Android SDK",
          "IOS": "Platform: iOS SDK", "HNA": "Platform: headless native", "RN": "Platform: React Native",
          "OTH": "Platform: headless other", "WV": "WebView"}
COLUMNS = ["Finding ID", "Check", "Sev", "Status", "Location", "Evidence", "Expected", "Guide", "First seen", "Last seen"]
PROGRESS = ["Run date", "Commit", "BLOCKER", "HIGH", "MEDIUM", "LOW", "Fixed", "New", "Reopened", "Retired"]
ROW_RX = re.compile(r"^\|\s*(?P<fid>[A-Z0-9]+-\d{2}-\d+)\s*<!-- fp: (?P<fp>\S+?)(?: def:(?P<def>\S+))? -->\s*\|")


def sev_of(text: str) -> str:
    word = (text or "").split(" ")[0].upper()
    return word if word in SEVERITIES + ("INFO",) else "MEDIUM"


def esc(text: str) -> str:
    return (text or "").replace("|", "\\|").replace("\n", " ")


def split_cells(line: str) -> list[str]:
    body = line.strip()[1:-1]
    return [c.strip() for c in re.split(r"(?<!\\)\|", body)]


def table(header: list[str], rows: list[list[str]]) -> str:
    widths = [max(len(h), *(len(r[i]) for r in rows)) if rows else len(h) for i, h in enumerate(header)]
    line = lambda cells: "| " + " | ".join(c.ljust(w) for c, w in zip(cells, widths)) + " |"
    return "\n".join([line(header), "| " + " | ".join("-" * w for w in widths) + " |"] + [line(r) for r in rows])


def parse_rows(text: str | None) -> list[dict]:
    rows = []
    for line in (text or "").splitlines():
        m = ROW_RX.match(line)
        if not m:
            continue
        cells = split_cells(line)
        rows.append({"fid": m["fid"], "fp": m["fp"], "def": None if m["def"] in (None, "-") else m["def"], "check": cells[1], "sev": cells[2],
                     "status": cells[3], "location": cells[4], "evidence": cells[5], "expected": cells[6],
                     "guide": cells[7], "first": cells[8], "last": cells[9]})
    return rows


def parse_progress(text: str | None) -> list[list[str]]:
    if not text or "## Progress" not in text:
        return []
    block = text.split("## Progress", 1)[1].split("\n## ", 1)[0]
    rows = [split_cells(l) for l in block.splitlines() if re.match(r"^\|\s*\d{4}-\d{2}-\d{2}\s*\|", l)]
    # Reports written before the Retired column existed have 9 cells.
    return [(r + ["0"] * len(PROGRESS))[:len(PROGRESS)] for r in rows]


def manual_key(text: str) -> str:
    """A manual item is identified by its check ID and check text, not its evidence, which moves."""
    return text.split(" (", 1)[0].split(" [", 1)[0].strip()


def parse_ticked(text: str | None) -> set[str]:
    return {manual_key(m.group(1)) for m in re.finditer(r"^- \[[xX]\] (.+)$", text or "", re.M)}


def location(r: dict) -> str:
    return f"{r['file']}:" + ", ".join(str(n) for n in r["lines"])


def evidence(r: dict) -> str:
    ev = (r.get("evidence") or "").replace("`", "'")
    return esc(ev) if ev.startswith("(absent)") or not ev else f"`{esc(ev)}`"


def with_definitions(results: list[dict]) -> list[dict]:
    """Results applied from the prose catalogue carry no hash: derive one from the rule's wording."""
    out = []
    for r in results:
        if not r.get("def") or r["def"].startswith("prose"):
            raw = json.dumps([r["id"], r.get("check"), r.get("expected")])
            r = {**r, "def": "p" + hashlib.sha1(raw.encode()).hexdigest()[:7]}
        out.append(r)
    return out


def merge(results: list[dict], previous: str | None, run_date: str):
    results = with_definitions(results)
    found = {f"{r['id']}:{r['file']}": r for r in results if r["outcome"] == "finding"}
    defs, outcomes = {}, {}
    for r in results:
        defs[r["id"]] = r["def"]
        outcomes.setdefault(r["id"], set()).add(r["outcome"])
    rows, changes = [], {"new": [], "fixed": [], "reopened": [], "retired": []}
    highest: dict[str, int] = {}
    for old in parse_rows(previous):
        cid, n = old["fid"].rsplit("-", 1)
        highest[cid] = max(highest.get(cid, 0), int(n))
        r = found.pop(old["fp"], None)
        row = dict(old)
        status = old["status"]
        if r is not None:
            if status.startswith("ACCEPTED"):
                new = status
            elif status in ("FIXED", "RETIRED"):
                new = "REOPENED"
                changes["reopened"].append(old["fid"])
            else:
                new = "OPEN"
            row.update(status=new, check=esc(r["check"]), sev=sev_of(r["severity"]), location=esc(location(r)),
                       evidence=evidence(r), expected=esc(r["expected"]), guide=esc(r["guide"]), last=run_date,
                       **{"def": r["def"]})
        elif status not in ("FIXED", "RETIRED"):
            cid_now = old["fp"].split(":", 1)[0]
            ran = outcomes.get(cid_now, set())
            if (cid_now not in defs or (old["def"] and defs[cid_now] != old["def"]) or ran <= {"na"}) \
                    and not status.startswith("ACCEPTED"):
                row["status"] = "RETIRED"
                changes["retired"].append(old["fid"])
            elif ran & {"pass", "finding"}:
                row["status"] = "FIXED"
                changes["fixed"].append(old["fid"])
            # else: the check could not decide this run (manual, info): leave the row as it was.
        rows.append(row)
    for fp, r in found.items():
        n = highest.get(r["id"], 0) + 1
        highest[r["id"]] = n
        fid = f"{r['id']}-{n}"
        rows.append({"fid": fid, "fp": fp, "def": r["def"], "check": esc(r["check"]), "sev": sev_of(r["severity"]),
                     "status": "NEW", "location": esc(location(r)), "evidence": evidence(r),
                     "expected": esc(r["expected"]), "guide": esc(r["guide"]), "first": run_date, "last": run_date})
        changes["new"].append(fid)
    return rows, changes


def render(doc: dict, previous: str | None, run_date: str, commit: str, repo: str, notes: dict | None = None) -> str:
    notes = notes or {}
    meta, results = doc.get("meta", {}), with_definitions(doc["results"])
    rows, changes = merge(results, previous, run_date)
    order = {r["id"]: i for i, r in enumerate(results)}
    category = {r["id"]: r["category"] for r in results}

    def cat_of(row):
        cid = row["fid"].rsplit("-", 1)[0]
        return category.get(cid) or PREFIX.get(cid.split("-")[0], "Other")

    open_rows = [r for r in rows if r["status"] in OPEN and r["sev"] != "INFO"]
    counts = {s: sum(1 for r in open_rows if r["sev"] == s) for s in SEVERITIES}
    progress = parse_progress(previous) + [[run_date, commit[:7], *(str(counts[s]) for s in SEVERITIES),
                                            str(len(changes["fixed"])), str(len(changes["new"])),
                                            str(len(changes["reopened"])), str(len(changes["retired"]))]]
    out = ["# Axeptio consent audit", "", f"- Repository: `{repo}` at `{commit[:7]}`", f"- Last run: {run_date}"]
    for plat in meta.get("platforms", []):
        ver = meta.get("sdk_versions", {}).get(plat, "unknown")
        out.append(f"- Detected: {plat}, native SDK {ver} (evidence: `{meta.get('evidence', {}).get(plat, '?')}`)")
    if meta.get("flows"):
        out.append(f"- Detected: flow {', '.join(f.capitalize() if f == 'brands' else f.upper() for f in meta['flows'])}")
    if meta.get("guide_commit"):
        out.append(f"- Guide: headless-cmp-client `{meta['guide_commit']}`")
    if meta.get("latest"):
        out.append("- Latest SDK: " + ", ".join(f"{p} {v}" for p, v in sorted(meta["latest"].items())))
    out += [f"- {h}" for h in notes.get("header", [])]
    out += ["", "Check `GET /mobile/changelog` for changes after this run.", "", "## Progress", "",
            table(PROGRESS, progress)]
    cats = {category.get(r["id"]) for r in results} | {cat_of(r) for r in rows}
    for cat in [c for c in CATEGORY_ORDER if c in cats] + sorted(c for c in cats if c and c not in CATEGORY_ORDER):
        mine = sorted((r for r in rows if cat_of(r) == cat),
                      key=lambda r: (order.get(r["fid"].rsplit("-", 1)[0], 999), int(r["fid"].rsplit("-", 1)[1])))
        out += ["", f"## {cat}", ""]
        if not mine:
            out.append("No findings.")
            continue
        out.append(table(COLUMNS, [[f"{r['fid']} <!-- fp: {r['fp']} def:{r['def'] or '-'} -->", r["check"], r["sev"],
                                    r["status"], r["location"], r["evidence"], r["expected"], r["guide"],
                                    r["first"], r["last"]] for r in mine]))
    ticked = parse_ticked(previous)
    manual = []
    for r in results:
        if r["outcome"] != "manual":
            continue
        text = f"{r['id']} — {r['check']}" + (f" ({r['evidence']})" if r.get("evidence") else "") + f" {r['guide']}"
        manual.append(("- [x] " if manual_key(text) in ticked else "- [ ] ") + text)
    out += ["", "## Manual verification", ""] + (manual or ["None."])
    na = [[r["id"], esc(r.get("reason") or "")] for r in results if r["outcome"] == "na"]
    out += ["", "## Not applicable", "", table(["Check", "Reason"], na) if na else "None."]
    out += ["", "## Guide gaps", ""] + ([f"- {g}" for g in notes.get("guide_gaps", [])] or ["None."])
    ki = [[esc(k["id"]), esc(k["applies"]), esc(k["status"])] for k in notes.get("known_issues", [])]
    out += ["", "## Known issues", "", table(["ID", "Applies because", "Status"], ki) if ki else "None."]
    info = [f"- {r['id']} — {r.get('evidence') or r['check']}" for r in results if r["outcome"] == "info"]
    out += ["", "## Info", ""] + (info or ["None."])
    return "\n".join(out) + "\n"


def summary(text: str, path: str) -> dict:
    rows = parse_rows(text)
    open_rows = [r for r in rows if r["status"] in OPEN and r["sev"] != "INFO"]
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    top = sorted(open_rows, key=lambda r: rank[r["sev"]])[:3]
    return {"path": path,
            "open": {s: sum(1 for r in open_rows if r["sev"] == s) for s in SEVERITIES},
            "top": [{"id": r["fid"], "sev": r["sev"], "check": r["check"], "guide": r["guide"]} for r in top]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--results", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--date", required=True)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--notes")
    a = ap.parse_args(argv)
    doc = json.loads(pathlib.Path(a.results).read_text())
    if not isinstance(doc.get("results"), list):
        print(json.dumps({"error": "results file has no results list; for a headless app write "
                                   "{\"meta\": {}, \"results\": [...]} yourself"}))
        return 2
    notes = json.loads(pathlib.Path(a.notes).read_text()) if a.notes else None
    out = pathlib.Path(a.out)
    previous = out.read_text() if out.exists() else None
    _, changes = merge(doc["results"], previous, a.date)
    text = render(doc, previous, a.date, a.commit, a.repo, notes)
    out.write_text(text)
    print(json.dumps({**summary(text, str(out)), **changes, "first_run": previous is None}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
