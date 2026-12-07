#!/usr/bin/env python3
"""Check every guide link in the skills against a checkout of headless-cmp-client.

A link https://github.com/axeptio/headless-cmp-client/blob/<guide_ref>/docs/<path>#<anchor>
(or /tree/<guide_ref>/...) must name the pinned guide_ref from checks.json, an existing
file and, when it has an anchor, a heading of that file. A link to master, or to any
other ref, fails: the checkout is at guide_ref, so only that ref is verified.
With --sections, also asserts that the native guides' sections are exactly the
snapshot the rules test maps to checks, so a new guide section fails CI.
Usage: check_links.py <guide-checkout> [--sections tests/guide-sections.json]
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
CHECKS = ROOT / "skills" / "axeptio-consent-audit" / "scripts" / "checks.json"
LINK = re.compile(r"https://github\.com/axeptio/headless-cmp-client/(?:blob|tree)/([^/)\s#>\"]+)/?([^)\s#>\"]*)(?:#([\w\-]+))?")


def guide_ref() -> str:
    """The single source of truth for the guide version the skills link to."""
    return json.loads(CHECKS.read_text())["guide_ref"]


def slug(heading: str) -> str:
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def anchors(path: pathlib.Path) -> set:
    out, fence, seen = set(), False, {}
    for line in path.read_text().splitlines():
        if line.startswith("```"):
            fence = not fence
        m = re.match(r"^#+ (.+)", line)
        if m and not fence:
            base = slug(m.group(1))
            n = seen.get(base, 0)
            seen[base] = n + 1
            out.add(base if n == 0 else f"{base}-{n}")
    return out


def sections(guide: pathlib.Path) -> list:
    out = []
    for name in ("native-android", "native-ios"):
        heads = [h for h in anchors_in_order(guide / "docs" / "guides" / f"{name}.md")]
        out += [f"{name}#{h}" for h in heads]
    return out


def anchors_in_order(path: pathlib.Path) -> list:
    out, fence = [], False
    for line in path.read_text().splitlines():
        if line.startswith("```"):
            fence = not fence
        m = re.match(r"^##+ (.+)", line)
        if m and not fence:
            out.append(slug(m.group(1)))
    return out


def main(argv):
    guide = pathlib.Path(argv[0])
    if "--sections" in argv:
        snapshot = json.loads(pathlib.Path(argv[argv.index("--sections") + 1]).read_text())["sections"]
        live = sections(guide)
        if live != snapshot:
            print("guide sections changed; update tests/guide-sections.json and tests/rules.json:")
            print(" added:", [s for s in live if s not in snapshot], "removed:", [s for s in snapshot if s not in live])
            return 1
    files = sorted(ROOT.glob("skills/**/*.md")) + sorted(ROOT.glob("skills/**/*.json")) + [ROOT / "README.md"]
    ref = guide_ref()
    broken = check(files, guide, ref, ROOT)
    for b in broken:
        print(b)
    total = sum(len(LINK.findall(f.read_text())) for f in files)
    print(f"guide_ref: {ref}, links: {total}, broken: {len(broken)}")
    return 1 if broken else 0


def check(files, guide: pathlib.Path, ref: str, root: pathlib.Path) -> list:
    """Broken links in files: wrong ref, missing file, or missing anchor in the guide checkout."""
    broken, cache = [], {}
    for f in files:
        for m in LINK.finditer(f.read_text()):
            used, rel, anchor = m.group(1), m.group(2).rstrip("/"), m.group(3)
            where = f.relative_to(root)
            if used != ref:
                broken.append(f"{where}: links ref {used}, expected {ref}: {m.group(0)}")
                continue
            target = guide / rel
            if not target.exists():
                broken.append(f"{where}: missing {rel}")
            elif anchor and target.is_file():
                if target not in cache:
                    cache[target] = anchors(target)
                if anchor not in cache[target]:
                    broken.append(f"{where}: missing #{anchor} in {rel}")
    return broken


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
