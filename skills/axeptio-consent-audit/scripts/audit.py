#!/usr/bin/env python3
"""Audit an app's Axeptio native SDK (Android, iOS) integration.

Reads the repository, applies every SDK-track check of checks.json and prints
one JSON document: detection metadata plus one result per check (and per file
for findings). Read-only; standard library only; Python 3.12+.

Usage: audit.py <repo> [--latest-android X.Y.Z] [--latest-ios X.Y.Z]
Exit codes: 0 done, 2 no native Axeptio SDK found.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import pathlib
import posixpath
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass

HERE = pathlib.Path(__file__).resolve().parent
CATALOGUE = json.loads((HERE / "checks.json").read_text())
CHECK_DEFS = {c["id"]: c for c in CATALOGUE["checks"]}
# Bump a check's revision when its logic changes, so old findings become RETIRED, not FIXED.
REVISION: dict[str, int] = {"AUTH-04": 6, "AND-02": 2, "AND-05": 3}

SOURCE = {".kt", ".java", ".swift", ".m", ".mm"}
BUILD = {".gradle", ".kts", ".toml", ".properties", ".xml", ".plist", ".pbxproj", ".resolved", ".xcconfig"}
XCODE_SCHEME = ".xcscheme"  # kept apart in Repo.schemes: read for AUTH-04's shipped configuration only
# Where Xcode stores schemes: shared or per-user, in a project or a workspace bundle.
XCODE_SCHEME_PATH = re.compile(
    r"(?:.*/)?[^/]+\.(?:xcodeproj|xcworkspace)/(?:xcshareddata|xcuserdata/[^/]+\.xcuserdatad)/xcschemes/[^/]+\.xcscheme")
SKIP_DIRS = {".git", "build", ".gradle", "Pods", "node_modules", ".build", "DerivedData", ".idea"}
MAX_BYTES = 1_000_000

LOG = re.compile(r"\b(Log\.[dviwe]|println|print|NSLog|os_log|logger\.\w+|Logger\.\w+)\s*\(")
BEARER = re.compile(r"(?i)(bearer|authtoken|auth_token)")
LITERAL_VAR = re.compile(r"(?i)\b(?:let|var|val)\s+(\w*(?:token|bearer)\w*)\s*(?::\s*\w+\s*)?=\s*\"([^\"<$\\][^\"]{7,})\"")
KEY_NAME = re.compile(r"(?i)(key|name|param|header|field)$")
SIGN_OUT = re.compile(r"\b(?:fun|func)\s+(?:sign_?[oO]ut|log_?[oO]ut)\b")
WEBVIEW = re.compile(r"\b(WebView|CustomTabsIntent|WKWebView|SFSafariViewController)\b")


class NoSdkError(Exception):
    """The repository has no Axeptio native SDK integration."""


def mask(value: str) -> str:
    return value[:4] + "…" if len(value) > 4 else "…"


def parse_version(raw: str | None) -> tuple[int, int, int] | None:
    if not raw:
        return None
    m = re.fullmatch(r"v?(\d+)\.(\d+)(?:\.(\d+))?", raw.strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)


def literal_tokens(line: str) -> list[str]:
    """Token-like string literals assigned to a token/bearer variable; key names are not tokens."""
    return [m.group(2) for m in LITERAL_VAR.finditer(line)
            if not KEY_NAME.search(m.group(1)) and not re.fullmatch(r"[A-Za-z_]+", m.group(2))
            and not re.search(r"\s", m.group(2))]


def listed_files(root: pathlib.Path) -> list[pathlib.Path]:
    """Tracked and untracked-but-not-ignored files; a plain walk outside a git work tree."""
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                             capture_output=True, check=True)
        return sorted(root / p for p in out.stdout.decode().split("\0") if p)
    except (OSError, subprocess.CalledProcessError):
        return sorted(root.rglob("*"))


class Repo:
    def __init__(self, root: pathlib.Path):
        self.root = root
        self.files: dict[str, list[str]] = {}
        self.schemes: dict[str, str] = {}  # Xcode schemes, out of every grep
        self.unread: set[str] = set()  # candidate files left out: too large or unreadable
        for p in listed_files(root):
            rel = p.relative_to(root)
            if any(part in SKIP_DIRS for part in rel.parts) or not p.is_file():
                continue
            scheme = p.suffix == XCODE_SCHEME and XCODE_SCHEME_PATH.fullmatch(rel.as_posix()) is not None
            if p.suffix not in SOURCE | BUILD and not scheme:
                continue  # a .xcscheme elsewhere is not an Xcode scheme
            if p.stat().st_size > MAX_BYTES:
                self.unread.add(rel.as_posix())
                continue
            try:
                text = p.read_text(errors="replace")
            except OSError:
                self.unread.add(rel.as_posix())
                continue
            if scheme:
                self.schemes[rel.as_posix()] = text
            else:
                self.files[rel.as_posix()] = text.splitlines()

    def grep(self, pattern, exts=None, files=None):
        rx = re.compile(pattern) if isinstance(pattern, str) else pattern
        hits = []
        for rel, lines in self.files.items():
            if exts and pathlib.PurePath(rel).suffix not in exts:
                continue
            if files is not None and rel not in files:
                continue
            for n, line in enumerate(lines, 1):
                if rx.search(line):
                    hits.append((rel, n, line))
        return hits

    def text(self, rel):
        return "\n".join(self.files.get(rel, []))

    def has(self, pattern, exts=None, files=None):
        return bool(self.grep(pattern, exts, files))


def definition(cid: str) -> str:
    """Hash of what decides the outcome: wording and links are left out, so editing them is not a rule change."""
    c = CHECK_DEFS[cid]
    raw = json.dumps([cid, c["severity"], c["platforms"], c["flow"], REVISION.get(cid, 1)])
    return hashlib.sha1(raw.encode()).hexdigest()[:8]


BEARER_VALUE = re.compile(r"(?i)((?:bearer|auth_?token)[\s:=\"']+)([A-Za-z0-9._\-]{8,})")


def clean(line: str, secrets=()) -> str:
    out = line.strip()
    for s in secrets:
        out = out.replace(s, mask(s))
    for value in literal_tokens(out):
        out = out.replace(value, mask(value))
    out = BEARER_VALUE.sub(lambda m: m.group(1) + mask(m.group(2)), out)
    return out[:120]


class Ctx:
    def __init__(self, repo: Repo, platforms, flows, latest, versions, secrets):
        self.repo, self.platforms, self.flows = repo, platforms, flows
        self.latest, self.versions, self.secrets = latest, versions, secrets
        self.out: list[dict] = []

    def emit(self, cid, outcome, hits=(), reason=None, evidence=None, severity=None):
        base = CHECK_DEFS[cid]
        hits = list(hits)
        if outcome != "finding":
            self.out.append(self._row(cid, outcome, None, [], evidence or "", reason, severity or base["severity"]))
            return
        by_file: dict[str, list] = {}
        for rel, n, line in hits:
            by_file.setdefault(rel, []).append((n, line))
        for rel in sorted(by_file):
            items = sorted(set(by_file[rel]))
            ev = evidence if evidence is not None else clean(items[0][1], self.secrets)
            self.out.append(self._row(cid, "finding", rel, sorted({n for n, _ in items}), ev, None,
                                      severity or base["severity"]))

    def _row(self, cid, outcome, rel, lines, evidence, reason, severity):
        base = CHECK_DEFS[cid]
        return {"id": cid, "outcome": outcome, "file": rel, "lines": lines, "evidence": evidence,
                "reason": reason, "severity": severity, "check": base["check"], "expected": base["expected"],
                "guide": base["guide"], "category": base["category"], "def": definition(cid)}

    def anchor(self, *patterns):
        """First hit of the first pattern that matches: where to anchor an (absent) finding."""
        for p in patterns:
            hits = self.repo.grep(p, SOURCE)
            if hits:
                return hits[0]
        return None

    def absent(self, cid, what, *anchors):
        hit = self.anchor(*anchors)
        if hit is None:
            rel = next(iter(self.repo.files))
            hit = (rel, 1, "")
        self.emit(cid, "finding", [hit], evidence=f"(absent) {what}")


# ---------- detection ----------

ANDROID_SIGNAL = r"io\.axeptio:sdk|import io\.axeptio\.sdk|module\s*=\s*\"io\.axeptio:sdk\""
IOS_SIGNAL = r"import AxeptioSDK|native-ios-sdk"


def detect(repo: Repo):
    platforms, evidence = [], {}
    for name, rx in (("android", ANDROID_SIGNAL), ("ios", IOS_SIGNAL)):
        hits = repo.grep(rx)
        if hits:
            platforms.append(name)
            evidence[name] = f"{hits[0][0]}:{hits[0][1]}"
    if not platforms:
        raise NoSdkError("no Axeptio native SDK found")
    flows = []
    if repo.has(r"AxeptioService\.Brands|\.flowType\(\.brands\)"):
        flows.append("brands")
    if repo.has(r"AxeptioService\.Publisher|\.flowType\(\.tcf\)"):
        flows.append("tcf")
    return platforms, flows or ["brands"], evidence


def gradle_variable(repo: Repo, name: str):
    """Value of a Gradle variable: its last version-like literal (val x = ... "X.Y.Z"), or gradle.properties."""
    for rel, n, line in repo.grep(rf"\b(?:val|def|var)\s+{re.escape(name)}\b|^\s*{re.escape(name)}\s*=", BUILD):
        found = re.findall(r"\"?(\d+\.\d+(?:\.\d+)?)\"?", line.split("=", 1)[-1])
        if found:
            return found[-1], (rel, n, line)
    return None, None


def android_version(repo: Repo):
    for rel, n, line in repo.grep(r"io\.axeptio:sdk:([^\"'\s)]+)", {".gradle", ".kts", ".toml"}):
        raw = re.search(r"io\.axeptio:sdk:([^\"'\s)]+)", line).group(1)
        var = re.fullmatch(r"\$\{?(\w+)\}?", raw)
        if var:
            value, _ = gradle_variable(repo, var.group(1))
            return (value or raw), (rel, n, line)
        return raw, (rel, n, line)
    for rel, n, line in repo.grep(r"module\s*=\s*\"io\.axeptio:sdk\"", {".toml"}):
        m = re.search(r"version\s*=\s*\"([^\"]+)\"", line)
        if m:
            return m.group(1), (rel, n, line)
        ref = re.search(r"version\.ref\s*=\s*\"([^\"]+)\"", line)
        if ref:
            for r2, n2, l2 in repo.grep(rf"^\s*{re.escape(ref.group(1))}\s*=\s*\"", files={rel}):
                return re.search(r"\"([^\"]+)\"", l2).group(1), (r2, n2, l2)
    return None, None


def ios_version(repo: Repo):
    for rel, lines in repo.files.items():
        if not rel.endswith("Package.resolved"):
            continue
        for i, line in enumerate(lines):
            if "native-ios-sdk" in line:
                for j in range(i, min(i + 8, len(lines))):
                    m = re.search(r"\"(version|branch|revision)\"\s*:\s*\"([^\"]+)\"", lines[j])
                    if m and m.group(1) != "revision":
                        raw = m.group(2) if m.group(1) == "version" else f"branch:{m.group(2)}"
                        return raw, (rel, j + 1, lines[j])
    for rel, n, line in repo.grep(r"minimumVersion\s*=\s*[\d.]+", {".pbxproj"}):
        if "native-ios-sdk" in repo.text(rel):
            return re.search(r"minimumVersion\s*=\s*([\d.]+)", line).group(1), (rel, n, line)
    for rel, n, line in repo.grep(r"native-ios-sdk.*(from|exact):\s*\"[\d.]+\"", {".swift"}):
        return re.search(r"\"([\d.]+)\"", line.split("native-ios-sdk", 1)[1]).group(1), (rel, n, line)
    return None, None


# ---------- checks ----------

def c_ver01(c: Ctx):
    for plat in c.platforms:
        raw, hit = c.versions[plat]
        cur, latest = parse_version(raw), parse_version(c.latest.get(plat))
        if cur is None or latest is None:
            c.emit("VER-01", "manual", evidence=f"{plat}: in use {raw or 'unknown'}, latest {c.latest.get(plat) or 'unresolved'}")
        elif cur < latest:
            sev = "HIGH" if cur[0] < latest[0] else "MEDIUM"
            c.emit("VER-01", "finding", [hit], evidence=f"{plat} SDK {raw}; latest {c.latest[plat]}", severity=sev)
        else:
            c.emit("VER-01", "pass")


def c_ver02(c: Ctx):
    hits = []
    for plat in c.platforms:
        raw, hit = c.versions[plat]
        if raw and ("+" in raw or raw.startswith("latest.") or raw.startswith("branch:")):
            hits.append(hit)
    hits += c.repo.grep(r"native-ios-sdk.*branch:", {".swift"})
    c.emit("VER-02", "finding" if hits else "pass", hits)


def _below(value: str, minimum: tuple) -> bool:
    v = parse_version(value if "." in value else value + ".0")
    return v is not None and v < minimum


ANDROID_TOOLCHAIN = [
    ("minSdk", r"\bminSdk(?:Version)?\s*(?:=\s*)?(\d+)", lambda v: int(v) < 33),
    ("compileSdk", r"\bcompileSdk(?:Version)?\s*(?:=\s*)?(\d+)", lambda v: int(v) < 36),
    ("JDK", r"jvmToolchain\((\d+)\)", lambda v: int(v) < 21),
    ("JDK", r"JavaVersion\.VERSION_(\d+)", lambda v: int(v) < 21),
    ("Kotlin", r"org\.jetbrains\.kotlin[\w.\-]*\"\)?\s*version\s*\"([\d.]+)\"", lambda v: _below(v, (2, 2, 0))),
    ("Kotlin", r"^\s*kotlin\s*=\s*\"([\d.]+)\"", lambda v: _below(v, (2, 2, 0))),
]
IOS_TOOLCHAIN = [
    ("iOS deployment target", r"IPHONEOS_DEPLOYMENT_TARGET\s*=\s*([\d.]+)", lambda v: _below(v, (17, 0, 0))),
    ("iOS deployment target", r"\.iOS\(\.v(\d+)", lambda v: int(v) < 17),
    ("Swift tools", r"swift-tools-version:\s*([\d.]+)", lambda v: _below(v, (5, 9, 0))),
    # Xcode 16 ships Swift 6, so a project last upgraded in Xcode 16+ meets the Swift 5.9 floor too.
    ("Xcode", r"LastUpgradeCheck\s*=\s*(\d+)", lambda v: int(v) < 1600),
]
REQUIRED_TOOLCHAIN = {"android": {"minSdk", "compileSdk", "JDK", "Kotlin"}, "ios": {"iOS deployment target", "Xcode"}}


def c_ver03(c: Ctx):
    """A pass needs every required value read and none below minimum; anything unread stays manual."""
    hits, seen = [], set()
    rules = (ANDROID_TOOLCHAIN if "android" in c.platforms else []) + (IOS_TOOLCHAIN if "ios" in c.platforms else [])
    for group, rx, bad in rules:
        for rel, n, line in c.repo.grep(rx, BUILD | {".swift"}):
            seen.add(group)
            if bad(re.search(rx, line).group(1)):
                hits.append((rel, n, line))
    missing = sorted(set().union(*(REQUIRED_TOOLCHAIN[p] for p in c.platforms)) - seen)
    if hits:
        c.emit("VER-03", "finding", hits)
    elif missing:
        c.emit("VER-03", "manual", evidence="not found in build files: " + ", ".join(missing))
    else:
        c.emit("VER-03", "pass")


def c_ver06(c: Ctx):
    known = [f"{p} {c.versions[p][0]}" for p in c.platforms if parse_version(c.versions[p][0])]
    if known:
        c.emit("VER-06", "info", evidence="list known issues for SDK " + ", ".join(known))
    else:
        c.emit("VER-06", "manual", evidence="SDK version unresolved")


BEARER_IN_URL = re.compile(r"(?i)[?&][\w-]+=\$?\{?[\w.]*(bearer|authtoken|auth_token)")


def c_auth02(c: Ctx):
    hits = [h for h in c.repo.grep(LOG, SOURCE) if BEARER.search(h[2])] + c.repo.grep(BEARER_IN_URL, SOURCE)
    c.emit("AUTH-02", "finding" if hits else "pass", hits)


def c_auth03(c: Ctx):
    rx = re.compile(r"putString\(|UserDefaults|SharedPreferences|\.edit\(\)")
    hits = [h for h in c.repo.grep(rx, SOURCE) if BEARER.search(h[2])]
    c.emit("AUTH-03", "finding" if hits else "pass", hits)


NOT_SHIPPED_CONDITIONS = (
    "DEBUG",  # set by Xcode in SWIFT_ACTIVE_COMPILATION_CONDITIONS for the Debug configuration only
    "targetEnvironment(simulator)",  # App Store and TestFlight binaries are device builds
)

SWIFT_DIRECTIVE = re.compile(r"^\s*#(if|elseif|else|endif)\b(.*)")
SWIFT_IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
SWIFT_BOOLEANS = {"true", "false"}  # literals, not compilation conditions
SWIFT_CONDITION_TOKEN = re.compile(r"\s*(&&|\|\||!|\(|\)|[A-Za-z_]\w*(?:\s*\([^()]*\))?)")


def _not_shipped_condition(text: str, shipped: frozenset[str] | None = None) -> bool:
    """The Swift #if condition is false in every shipped build: a listed term, an && with one, an || of only them.

    A term is never shipped when it is in NOT_SHIPPED_CONDITIONS or, when shipped (the custom conditions in effect
    in the shipped configuration) is known, a bare custom condition absent from it. Anything else, negations and
    unparsable text included, is not proven never-shipped, so it stays a finding.
    """
    text = re.sub(r"/\*.*?\*/|//.*", "", text).strip()
    tokens, pos = [], 0
    while pos < len(text):
        m = SWIFT_CONDITION_TOKEN.match(text, pos)
        if not m:
            return False
        tokens.append(re.sub(r"\s+", "", m.group(1)))
        pos = m.end()
    if not tokens:
        return False
    i = 0

    def disjunction() -> bool:
        nonlocal i
        result = conjunction()
        while i < len(tokens) and tokens[i] == "||":
            i += 1
            result = conjunction() and result
        return result

    def conjunction() -> bool:
        nonlocal i
        result = term()
        while i < len(tokens) and tokens[i] == "&&":
            i += 1
            result = term() or result
        return result

    def term() -> bool:
        nonlocal i
        if i >= len(tokens) or tokens[i] in ("&&", "||", ")"):
            raise ValueError("expected a term")
        token = tokens[i]
        i += 1
        if token == "!":
            term()
            return False
        if token == "(":
            result = disjunction()
            if i >= len(tokens) or tokens[i] != ")":
                raise ValueError("unbalanced parenthesis")
            i += 1
            return result
        if token in NOT_SHIPPED_CONDITIONS:
            return True
        return (shipped is not None and token not in shipped and token not in SWIFT_BOOLEANS
                and SWIFT_IDENTIFIER.fullmatch(token) is not None)

    try:
        result = disjunction()
    except (ValueError, RecursionError):  # unparsable or too deep: not proven never-shipped
        return False
    return result and i == len(tokens)


SWIFT_STRING_OPEN = re.compile(r'(#*)("""|")')
SWIFT_REGEX_OPEN = re.compile(r"(#+)/(\s*$)?")


def _swift_lex_line(line: str, ctx: list[tuple[str, int]]) -> None:
    """Advance ctx, the open Swift contexts, over one line: ("block", 0) a block comment (they nest), ("str", n) or
    ("mstr", n) a single- or multi-line string literal with n raw-string hashes, ("regex", n) or ("mregex", n) a
    single- or multi-line extended regex literal #/…/# with n hashes, ("interp", p) an interpolation with p open
    parentheses. Raises ValueError when the state is unknown: a single-line literal left open at the end of the
    line, or a block comment opened after a bare "/" on the same line (maybe a /…/ regex literal, maybe a
    division) and still open at its end."""
    i, slash, suspect = 0, False, None
    while i < len(line):
        kind, depth = ctx[-1] if ctx else ("code", 0)
        if kind == "block":
            step = line[i:i + 2]
            if step == "/*":
                ctx.append(("block", 0))
            elif step == "*/":
                ctx.pop()
            i += 2 if step in ("/*", "*/") else 1
        elif kind in ("regex", "mregex"):
            if line[i] == "\\":
                i += 2
            elif line.startswith("/" + "#" * depth, i):
                ctx.pop()
                i += 1 + depth
            else:
                i += 1
        elif kind in ("str", "mstr"):
            hashes = "#" * depth
            if line.startswith("\\" + hashes, i):
                i += 1 + depth
                if line.startswith("(", i):
                    ctx.append(("interp", 0))
                i += 1
            elif line.startswith(('"""' if kind == "mstr" else '"') + hashes, i):
                ctx.pop()
                i += (3 if kind == "mstr" else 1) + depth
            else:
                i += 1
        elif line.startswith("//", i):
            break
        elif line.startswith("/*", i):
            if slash and suspect is None:
                suspect = len(ctx)
            ctx.append(("block", 0))
            i += 2
        elif m := SWIFT_REGEX_OPEN.match(line, i):
            ctx.append(("regex" if m.group(2) is None else "mregex", len(m.group(1))))
            i = m.end()
        elif m := SWIFT_STRING_OPEN.match(line, i):
            ctx.append(("mstr" if m.group(2) == '"""' else "str", len(m.group(1))))
            i = m.end()
        else:
            slash = slash or line[i] == "/"
            if kind == "interp" and line[i] in "()":
                if line[i] == ")" and not depth:
                    ctx.pop()
                else:
                    ctx[-1] = ("interp", depth + (1 if line[i] == "(" else -1))
            i += 1
    if any(kind in ("str", "regex") for kind, _ in ctx):
        raise ValueError("single-line literal not closed on its line")
    if suspect is not None and len(ctx) > suspect:
        raise ValueError("block comment after a bare / left open: maybe inside a regex literal")


def _ios_not_shipped_guarded(lines, idx, shipped: frozenset[str] | None = None) -> bool:
    """Line idx sits in an #if branch whose condition is never true in a shipped build, at any nesting depth.

    One stack entry per open #if: whether its current branch is never shipped. An #elseif branch is never shipped
    when its own condition is (it is an && with the negated earlier ones); an #else branch never is. A directive
    counts only at the start of a line outside any block comment or multi-line string; when the lexer cannot tell
    (a single-line string left open), nothing is exempt. shipped: see _not_shipped_condition.
    """
    stack: list[bool] = []
    ctx: list[tuple[str, int]] = []
    for line in lines[:idx]:
        m = None if ctx else SWIFT_DIRECTIVE.match(line)
        try:
            _swift_lex_line(line, ctx)
        except ValueError:
            return False
        if not m:
            continue
        keyword, condition = m.groups()
        if keyword == "if":
            stack.append(_not_shipped_condition(condition, shipped))
        elif stack and keyword == "elseif":
            stack[-1] = _not_shipped_condition(condition, shipped)
        elif stack and keyword == "else":
            stack[-1] = False
        elif stack and keyword == "endif":
            stack.pop()
    return any(stack)


NOT_SHIPPED_SOURCE_SETS = (
    "debug",  # debug build type: never published
    "*Debug",  # flavour + debug build type, e.g. freeDebug
    "test",  # unit tests: never packaged
    "testRelease",  # unit tests of the release build type; exact, since testXRelease may be a shipped flavour
    "testFixtures",  # test fixtures: test classpath only
    "androidTest*",  # instrumented tests: separate test APK
)


KMP_TEST_SOURCE_SETS = (
    "commonTest",  # Kotlin Multiplatform common tests: never packaged
    "androidUnitTest",  # KMP Android unit tests: test classpath only
    "androidInstrumentedTest",  # KMP Android instrumented tests: separate test APK
)

KMP_TARGETS = (
    "jvm", "js", "wasmJs", "wasmWasi",  # JVM and web targets: <name>Test
    "iosArm64", "iosX64", "iosSimulatorArm64",  # iOS targets
    "macosX64", "macosArm64", "tvosArm64", "tvosX64", "tvosSimulatorArm64",  # other Apple targets
    "watchosArm32", "watchosArm64", "watchosX64", "watchosSimulatorArm64", "watchosDeviceArm64",  # watchOS targets
    "linuxX64", "linuxArm64", "mingwX64",  # desktop native targets
    "androidNativeArm32", "androidNativeArm64", "androidNativeX86", "androidNativeX64",  # Android native targets
)

DEFAULT_BUILD_TYPES = ("debug", "release")  # created by the Android Gradle plugin in every module


def _source_set(rel: str) -> tuple[str, str] | None:
    """(module directory, source set) of a file under <module>/src/<source set>/, else None."""
    parts = pathlib.PurePosixPath(rel).parts
    if "src" not in parts[:-1]:
        return None
    i = parts.index("src")
    return "/".join(parts[:i]), parts[i + 1]


def _not_shipped(rel: str) -> bool:
    found = _source_set(rel)
    return bool(found) and any(fnmatch.fnmatchcase(found[1], p) for p in NOT_SHIPPED_SOURCE_SETS + KMP_TEST_SOURCE_SETS)


GRADLE_QUOTES = (
    '"""',  # Kotlin raw string / Groovy GString, may span lines
    "'''",  # Groovy triple-single-quoted string, may span lines
    '"',  # string with escapes and ${…} templates
    "'",  # Groovy string or Kotlin char literal
)
GRADLE_CLOSERS = {")": "(", "]": "[", "}": "{"}
CONTAINER_CALLS = (
    "all", "configureEach", "whenObjectAdded",  # a block applied to every entry: per-entry values unknown
    "each", "forEach", "matching", "withType",  # iterate or filter entries: not an entry name
    "apply", "also", "run", "with", "let",  # scope functions: the receiver is not an entry name
)
GRADLE_ENTRY = re.compile(r"(?:\b(?:create|getByName|register|maybeCreate)\s*\(\s*[\"'](\w+)[\"']\s*\)|\b(\w+))\s*\{")
DEBUGGABLE_WORD = re.compile(r"\b(?:isDebuggable|debuggable|setDebuggable|initWith)\b")
DEBUGGABLE_STATEMENT = re.compile(r"(?:isDebuggable\s*=\s*|debuggable(?:\s*=\s*|\s+))(true|false)|(?:debuggable|setDebuggable)\s*\(\s*(true|false)\s*\)")
INIT_WITH_DEBUG_STATEMENT = re.compile(r"initWith\s*(?:\(\s*(?:buildTypes\s*\.\s*)?(?:getByName\s*\(\s*[\"']debug[\"']\s*\)|debug)\s*\)|\s+(?:buildTypes\s*\.\s*)?debug)")
FLAVOR_DIMENSIONS = re.compile(r"\bflavorDimensions\b[^\n]*")
QUOTED_NAME = re.compile(r"[\"'](\w+)[\"']")
DIMENSION = re.compile(r"\b(?:dimension|setDimension)\s*(?:=\s*|\(\s*|\s+)[\"'](\w+)[\"']")
KMP_TARGET = re.compile(rf"\b({'|'.join(KMP_TARGETS)})\s*(?:\(\s*(?:[\"'](\w+)[\"'])?|\{{)")
KMP_TEST_INTERMEDIATE = re.compile(r"\bval\s+(\w+)\s+by\s+(?:creating|getting)\s*\{|\b(?:create|getByName|register)\s*\(\s*[\"'](\w+)[\"']\s*\)\s*\{")
WHITESPACE = re.compile(r"[\s;]*")


def _comment_end(text: str, at: int, nested: bool) -> int:
    """Index just past the block comment opened at `at`, or -1 when it never closes. Kotlin nests them, Groovy does not."""
    depth, i = 0, at
    while i < len(text):
        if text.startswith("/*", i) and (nested or depth == 0):
            depth, i = depth + 1, i + 2
        elif text.startswith("*/", i):
            depth, i = depth - 1, i + 2
            if depth == 0:
                return i
        else:
            i += 1
    return -1


@dataclass(frozen=True)
class GradleText:
    """A build file read once by a lexer into two same-length views.

    `code` keeps only code: comments and string contents are blanked; the quotes of a string written in code stay,
    so a quoted name is known to start in code. `names` blanks comments and string braces only, so quoted DSL
    names such as create("qa") stay readable. `close` maps each opening code delimiter to its closing one.
    """
    names: str
    code: str
    close: dict[int, int]

    @classmethod
    def parse(cls, text: str, nested_comments: bool) -> GradleText | None:
        """None when the file cannot be read: an unterminated comment or string, or unbalanced or out-of-order delimiters."""
        names, code = list(text), list(text)
        close, stack, modes = {}, [], []  # modes: ["str", quote] or ["tmpl", depth] while inside a string

        def blank(a, b, keep):
            for k in range(a, min(b, len(text))):
                if text[k] != "\n":
                    code[k] = " "
                    if not keep or text[k] in "{}":
                        names[k] = " "

        i = 0
        while i < len(text):
            if modes and modes[-1][0] == "str":
                quote = modes[-1][1]
                if text.startswith(quote, i):
                    if len(modes) > 1:
                        blank(i, i + len(quote), True)
                    modes.pop()
                    i += len(quote)
                elif text[i] == "\\" and quote != '"""':
                    blank(i, i + 2, True)
                    i += 2
                elif text.startswith("${", i) and quote[0] == '"':
                    blank(i, i + 2, True)
                    modes.append(["tmpl", 0])
                    i += 2
                elif text[i] == "\n" and len(quote) == 1:
                    return None
                else:
                    blank(i, i + 1, True)
                    i += 1
                continue
            if text.startswith("//", i):
                end = text.find("\n", i)
                end = len(text) if end < 0 else end
                blank(i, end, False)
                i = end
                continue
            if text.startswith("/*", i):
                end = _comment_end(text, i, nested_comments)
                if end < 0:
                    return None
                blank(i, end, False)
                i = end
                continue
            quote = next((q for q in GRADLE_QUOTES if text.startswith(q, i)), None)
            if quote:
                if modes:
                    blank(i, i + len(quote), True)
                modes.append(["str", quote])
                i += len(quote)
                continue
            ch = text[i]
            if modes:  # code of a ${…} template: part of the string around it
                blank(i, i + 1, True)
                if ch == "{":
                    modes[-1][1] += 1
                elif ch == "}" and modes[-1][1]:
                    modes[-1][1] -= 1
                elif ch == "}":
                    modes.pop()
            elif ch in "([{":
                stack.append(i)
            elif ch in GRADLE_CLOSERS:
                if not stack or text[stack[-1]] != GRADLE_CLOSERS[ch]:
                    return None
                close[stack.pop()] = i
            i += 1
        if stack or modes:
            return None
        return cls("".join(names), "".join(code), close)

    def finditer(self, rx: re.Pattern, pos: int = 0, endpos: int | None = None):
        """Matches in `names` that start in code, never inside a string or a comment."""
        for m in rx.finditer(self.names, pos, len(self.names) if endpos is None else endpos):
            if self.code[m.start()] == self.names[m.start()]:
                yield m


Span = tuple[int, int]


def _blocks(g: GradleText, name: str, span: Span) -> list[tuple[int, Span]]:
    """(opener index, body span) of each outermost `name { … }` block in span."""
    found, (at, end) = [], span
    rx = re.compile(rf"\b{name}\s*\{{")
    while (m := rx.search(g.code, at, end)):
        body = (m.end(), g.close[m.end() - 1])
        found.append((m.start(), body))
        at = body[1] + 1
    return found


def _top_level(g: GradleText, span: Span) -> list[Span]:
    """Parts of a block body outside its nested blocks: statements that always run."""
    parts, (at, end) = [], span
    while (brace := g.code.find("{", at, end)) >= 0:
        parts.append((at, brace))
        at = g.close[brace] + 1
    return parts + [(at, end)]


def _statements(g: GradleText, span: Span) -> list[Span]:
    """Unconditional statements of a block body: split at newlines and `;` outside brackets, nested blocks left out."""
    found = []
    for s, e in _top_level(g, span):
        start = i = s
        while i < e:
            if g.code[i] in "([":
                i = g.close[i] + 1
                continue
            if g.code[i] in "\n;":
                found.append((start, i))
                start = i + 1
            i += 1
        found.append((start, e))
    trimmed = []
    for s, e in found:
        text = g.code[s:e]
        if text.strip():
            trimmed.append((s + len(text) - len(text.lstrip()), s + len(text.rstrip())))
    return trimmed


def _entries(g: GradleText, span: Span) -> list[tuple[str, Span]] | None:
    """(name, body) of each entry of a Gradle container body; None when it holds anything else."""
    found, (at, end) = [], span
    while (at := WHITESPACE.match(g.code, at, end).end()) < end:
        m = GRADLE_ENTRY.match(g.names, at, end)
        if not m or m.group(2) in CONTAINER_CALLS:
            return None
        body = (m.end(), g.close[m.end() - 1])
        found.append((m.group(1) or m.group(2), body))
        at = body[1] + 1
    return found


def _direct_blocks(g: GradleText, name: str, span: Span) -> list[tuple[int, Span]] | None:
    """`name { }` blocks that are unconditional statements of span; None when one sits anywhere else in it."""
    starts = {s for s, _ in _statements(g, span)}
    blocks = _blocks(g, name, span)
    return blocks if all(opener in starts for opener, _ in blocks) else None


def _container(g: GradleText, androids: list[Span], name: str) -> list[tuple[str, Span]] | None:
    """Entries of every `name { }` statement of android { }; None when unreadable or when `name` is used anywhere else."""
    blocks = []
    for span in androids:
        direct = _direct_blocks(g, name, span)
        if direct is None:
            return None
        blocks += direct
    for m in re.finditer(rf"\b{name}\b", g.code):
        if all(m.start() != opener and not body[0] <= m.start() < body[1] for opener, body in blocks):
            return None
    entries = []
    for _, body in blocks:
        found = _entries(g, body)
        if found is None:
            return None
        entries += found
    return entries


def _debuggable(g: GradleText, body: Span, value: bool | None, types: dict[str, bool | None]) -> bool | None:
    """`value` after the type's own statements in file order; None (unresolved) when debuggable or initWith
    appears in any other form: conditional, computed, nested or inside another statement."""
    recognised = {}
    for s, e in _statements(g, body):
        if (m := DEBUGGABLE_STATEMENT.fullmatch(g.names, s, e)):
            recognised[s] = (m.group(1) or m.group(2)) == "true"
        elif INIT_WITH_DEBUG_STATEMENT.fullmatch(g.names, s, e):
            recognised[s] = types.get("debug", True)
    for m in DEBUGGABLE_WORD.finditer(g.code, *body):
        value = recognised.get(m.start())
    return value


def _camel(*names: str) -> str:
    return names[0] + "".join(n[:1].upper() + n[1:] for n in names[1:])


def _flavour_combinations(g: GradleText, androids: list[Span], flavours: list[tuple[str, Span]]) -> list[str] | None:
    """Every full flavour combination in flavorDimensions order; [""] without flavours; None when unresolved."""
    dims = [q.group(1) for span in androids for m in g.finditer(FLAVOR_DIMENSIONS, *span)
            for q in g.finditer(QUOTED_NAME, m.start(), m.end())]
    if not flavours:
        return None if dims else [""]
    by_dim: dict[str, list[str]] = {d: [] for d in dims}
    for name, body in flavours:
        found = [m.group(1) for s, e in _top_level(g, body) for m in g.finditer(DIMENSION, s, e)]
        key = found[-1] if found else (dims[0] if len(dims) == 1 else None)
        if key not in by_dim:
            return None
        by_dim[key].append(name)
    if not all(by_dim.values()):
        return None
    combos = [""]
    for d in dims:
        combos = [_camel(c, f) if c else f for c in combos for f in by_dim[d]]
    return combos


def _android_not_shipped(g: GradleText) -> set[str]:
    """Source sets the module's own android { } block declares as never published; empty when anything is unresolved."""
    blocks = _direct_blocks(g, "android", (0, len(g.code)))
    if blocks is None:
        return set()
    androids = [body for _, body in blocks]
    declared, flavours = _container(g, androids, "buildTypes"), _container(g, androids, "productFlavors")
    if declared is None or flavours is None:
        return set()
    types: dict[str, bool | None] = {}
    for name, body in declared:
        types[name] = _debuggable(g, body, types.get(name, name == "debug"), types)
    combos = _flavour_combinations(g, androids, flavours)
    if combos is None:
        return set()
    debuggable = {t for t, d in types.items() if d}
    all_types = set(types) | set(DEFAULT_BUILD_TYPES)
    variants = {t: {_camel(c, t) if c else t for c in combos} for t in all_types}
    excluded = debuggable | {v for t in debuggable for v in variants[t]}
    shipped = {f for f, _ in flavours} | set(combos) | all_types | {v for vs in variants.values() for v in vs}
    tests = {_camel("test", v) for t in all_types for v in variants[t]}
    return excluded | (tests - shipped)


def _kmp_not_shipped(g: GradleText) -> set[str]:
    """<target>Test of each target declared in kotlin { }, and test intermediates that dependsOn(commonTest)."""
    excluded = set()
    for _, (s, e) in _blocks(g, "kotlin", (0, len(g.code))):
        excluded |= {(m.group(2) or m.group(1)) + "Test" for m in g.finditer(KMP_TARGET, s, e)}
        for m in g.finditer(KMP_TEST_INTERMEDIATE, s, e):
            if re.search(r"\bdependsOn\s*\(\s*commonTest\b", g.code[m.end():g.close[m.end() - 1]]):
                excluded.add(m.group(1) or m.group(2))
    return excluded


def _declared_not_shipped(repo: Repo, module: str) -> set[str]:
    """Extra not-shipped source sets read from the module's build file only; empty when it is missing or unreadable."""
    prefix = f"{module}/" if module else ""
    rel = f"{prefix}build.gradle.kts" if f"{prefix}build.gradle.kts" in repo.files else f"{prefix}build.gradle"
    g = GradleText.parse(repo.text(rel), nested_comments=rel.endswith(".kts"))
    if g is None:
        return set()  # unterminated or unbalanced: blocks cannot be trusted
    return _android_not_shipped(g) | _kmp_not_shipped(g)


PLIST_TOKEN = re.compile(r"""
    (?P<skip>\s+ | //[^\n]* | /\*.*?\*/)
  | "(?P<string>(?:[^"\\]|\\.)*)"
  | (?P<word>(?:[^\s"=;,(){}/] | /(?![/*]))+)
  | (?P<punct>[=;,(){}])
""", re.S | re.X)
EOF_TOKEN = ("eof", None)


def _plist_tokens(text):
    pos = 0
    while pos < len(text):
        m = PLIST_TOKEN.match(text, pos)
        if not m:
            raise ValueError(f"unexpected character at {pos}")
        pos = m.end()
        if m.lastgroup != "skip":
            yield m.lastgroup, m.group(m.lastgroup)


class _PlistParser:
    def __init__(self, text):
        self._toks = list(_plist_tokens(text))
        self._i = 0

    def parse(self):
        root = self._value()
        if (tok := self._next()) != EOF_TOKEN:
            raise ValueError(f"trailing {tok}")
        return root

    def _peek(self):
        return self._toks[self._i] if self._i < len(self._toks) else EOF_TOKEN

    def _next(self):
        tok = self._peek()
        self._i += tok != EOF_TOKEN
        return tok

    def _expect(self, punct):
        if (tok := self._next()) != ("punct", punct):
            raise ValueError(f"expected {punct}, got {tok}")

    def _value(self):
        match self._next():
            case ("string" | "word", v):
                return v
            case ("punct", "{"):
                return self._dict()
            case ("punct", "("):
                return self._array()
            case tok:
                raise ValueError(f"unexpected {tok}")

    def _dict(self):
        d = {}
        while True:
            match self._next():
                case ("punct", "}"):
                    return d
                case ("string" | "word", key):
                    self._expect("=")
                    d[key] = self._value()
                    self._expect(";")
                case tok:
                    raise ValueError(f"expected key or }}, got {tok}")

    def _array(self):
        items = []
        while self._peek() != ("punct", ")"):
            items.append(self._value())
            match self._next():
                case ("punct", ","):
                    pass
                case ("punct", ")"):
                    return items
                case tok:
                    raise ValueError(f"expected , or ), got {tok}")
        self._next()
        return items


def _plist(text: str):
    """Parse an old-style (OpenStep) property list such as project.pbxproj; ValueError when malformed."""
    return _PlistParser(text).parse()


TEST_PRODUCT_TYPES = {"com.apple.product-type.bundle.unit-test", "com.apple.product-type.bundle.ui-testing"}
PBX_GROUPS = {"PBXGroup", "PBXVariantGroup"}


def _xcode_targets(project: str, text: str) -> dict[str, set[str]]:
    """Repo path of each file (or Xcode 16 synchronized folder) a target compiles, to the kinds of those targets:
    "test" (unit or UI test bundle), "ship" (any other product) or "unknown" (folder with membership exceptions,
    or the project's whole folder when the project cannot be parsed)."""
    root = pathlib.PurePosixPath(project).parent.parent  # the folder holding App.xcodeproj
    try:
        objects = {k: o for k, o in _plist(text)["objects"].items() if isinstance(o, dict)}
    except (ValueError, RecursionError, KeyError, TypeError, AttributeError):
        return {posixpath.normpath(root.as_posix()): {"unknown"}}  # unreadable: its whole folder stays a finding
    path = _pbx_paths(root, objects)
    found: dict[str, set[str]] = {}

    def add(oid, kind):
        if (p := path(oid)) is not None:
            found.setdefault(p, set()).add(kind)

    for t in objects.values():
        if t.get("isa") != "PBXNativeTarget":
            continue
        kind = "test" if t.get("productType") in TEST_PRODUCT_TYPES else "ship"
        for phase in t.get("buildPhases", []):
            if objects.get(phase, {}).get("isa") == "PBXSourcesBuildPhase":
                for build_file in objects[phase].get("files", []):
                    add(objects.get(build_file, {}).get("fileRef"), kind)
        for group in t.get("fileSystemSynchronizedGroups", []):
            add(group, "unknown" if objects.get(group, {}).get("exceptions") else kind)
    return found


def _pbx_paths(root: pathlib.PurePosixPath, objects: dict):
    """Resolver from a project object id to its repo path, None when it is not a repo file; root holds App.xcodeproj."""
    parent = {child: gid for gid, o in objects.items() if o.get("isa") in PBX_GROUPS for child in o.get("children", [])}

    main = next((o.get("mainGroup") for o in objects.values() if o.get("isa") == "PBXProject"), None)

    def path(oid):
        parts = []
        for _ in objects:  # bounded: a malformed group cycle stays unresolved
            o = objects.get(oid)
            if o is None:
                return None  # dangling, or orphaned: no group leads to the main group
            if "path" in o:
                parts.append(o["path"])
            if o.get("sourceTree") == "SOURCE_ROOT":
                break
            if o.get("sourceTree") != "<group>":
                return None  # SDK, build products or absolute: not a repo file
            if oid == main:
                break
            oid = parent.get(oid)
        else:
            return None
        return posixpath.normpath(root.joinpath(*reversed(parts)).as_posix())

    return path


SPM_TARGET = re.compile(r"\.(testTarget|target|executableTarget|macro|plugin)\s*\(")
SPM_ARG = re.compile(r"\b(name|path)\s*:\s*")
SWIFT_NOISE = re.compile(r'//[^\n]*|/\*|#+"|"""|"(?:\\.|[^"\\\n])*"?')


def _swift_mask(text: str) -> str | None:
    """text with comments and string contents blanked, same length; None for a literal the audit does not read
    (unterminated, raw, multi-line or interpolated)."""
    out, pos = [], 0
    while m := SWIFT_NOISE.search(text, pos):
        tok, end = m.group(0), m.end()
        if tok == "/*":
            level = 1
            while level:  # Swift block comments nest
                if end >= len(text):
                    return None
                step = text[end:end + 2]
                level += {"/*": 1, "*/": -1}.get(step, 0)
                end += 2 if step in ("/*", "*/") else 1
            body = re.sub(r"[^\n]", " ", text[m.start():end])
        elif tok.startswith("//"):
            body = " " * len(tok)
        elif tok[0] == "#" or tok == '"""' or len(tok) < 2 or tok[-1] != '"' or "\\(" in tok:
            return None
        else:
            body = '"' + " " * (len(tok) - 2) + '"'
        out += [text[pos:m.start()], body]
        pos = end
    return "".join(out) + text[pos:]


def _spm_args(masked: str, text: str, start: int, close: int) -> dict[str, str] | None:
    """name and path of the declaration whose arguments span masked[start:close]; None when one is not a literal."""
    named = {}
    for m in SPM_ARG.finditer(masked, start, close):
        before = masked[start:m.start()]
        if sum(map(before.count, "([{")) != sum(map(before.count, ")]}")):
            continue  # nested, e.g. .product(name:) in dependencies
        lit = re.compile(r'"( *)"\s*(?:,|$)').match(masked, m.end(), close)
        if not lit:
            return None
        named[m.group(1)] = text[lit.start(1):lit.end(1)]
    return named


def _spm_targets(package: str, text: str) -> dict[str, set[str]]:
    """Repo folder of each Package.swift target to its kind: "test" for .testTarget, else "ship";
    the whole package folder is "unknown" when a declaration cannot be read."""
    root, found, pos = pathlib.PurePosixPath(package).parent, {}, 0
    unknown = {posixpath.normpath(root.as_posix()): {"unknown"}}
    masked = _swift_mask(text)
    if masked is None or any(masked.count(o) != masked.count(c) for o, c in ("()", "[]", "{}")):
        return unknown  # unreadable literal or unbalanced delimiters: declarations cannot be delimited
    while m := SPM_TARGET.search(masked, pos):
        _, pos = _args(masked, m.end() - 1)  # resume after the declaration: nested .target(name:) are dependencies
        named = _spm_args(masked, text, m.end(), pos - 1)
        if named is None:
            return unknown
        if "name" not in named:
            continue
        test = m.group(1) == "testTarget"
        folder = named.get("path", f"{'Tests' if test else 'Sources'}/{named['name']}")
        found.setdefault(posixpath.normpath(root.joinpath(folder).as_posix()), set()).add("test" if test else "ship")
    return found


def _ios_index(repo: Repo, name: str, resolve) -> dict[str, set[str]]:
    """Target membership of every project.pbxproj (_xcode_targets) or Package.swift (_spm_targets) of the repo."""
    index: dict[str, set[str]] = {}
    for rel in repo.files:
        if pathlib.PurePosixPath(rel).name == name:
            for p, kinds in resolve(rel, repo.text(rel)).items():
                index.setdefault(p, set()).update(kinds)
    return index


def _membership(index: dict[str, set[str]], rel: str) -> set[str]:
    """Kinds of the targets compiling rel: entries for rel itself or any folder holding it."""
    p = pathlib.PurePosixPath(rel)
    return set().union(*(index.get(a.as_posix(), set()) for a in (p, *p.parents)))


def _ios_test_only(index: dict[str, set[str]], rel: str) -> bool:
    """Only test targets compile rel. Unresolved membership is not test-only, so it stays a finding."""
    return _membership(index, rel) == {"test"}


class _Unresolved(Exception):
    """A build setting the audit cannot resolve: the shipped configuration then exempts nothing extra."""


SWIFT_CONDITIONS = "SWIFT_ACTIVE_COMPILATION_CONDITIONS"
SWIFT_FLAGS = "OTHER_SWIFT_FLAGS"  # -D defines a condition too
INHERITED = {"$(inherited)", "${inherited}"}
XCCONFIG_ASSIGN = re.compile(r"([A-Za-z_]\w*(?:\[[^\]]*\])*)\s*=(.*)")


def _archive_configurations(repo: Repo) -> set[str]:
    """buildConfiguration of the ArchiveAction of every scheme the repo tracks, shared (xcshareddata) or user
    (xcuserdata): any of them may archive the build that ships. Release when the repo tracks none."""
    names = set()
    for rel, text in repo.schemes.items():
        if "<!DOCTYPE" in text:  # Xcode never writes one: no entity expansion
            raise _Unresolved(rel)
        root = ET.fromstring(text)
        archive = root.find("ArchiveAction") if root.tag == "Scheme" else None
        name = archive.get("buildConfiguration") if archive is not None else None
        if not name:
            raise _Unresolved(rel)
        names.add(name)
    return names or {"Release"}


def _setting_tokens(value) -> list[str]:
    """Whitespace-separated tokens of a string or array setting; AttributeError on any other shape."""
    return [token for item in (value if isinstance(value, list) else [value]) for token in item.split()]


def _conditions_level(settings: dict) -> list[str] | None:
    """SWIFT_ACTIVE_COMPILATION_CONDITIONS tokens one level (build settings or xcconfig) sets, None when unset.

    Unresolved: a conditional assignment (KEY[sdk=…]), a token that is neither a condition name nor $(inherited),
    or OTHER_SWIFT_FLAGS that may define a condition (-D, or a variable that may expand to one)."""
    if any(key.startswith((SWIFT_CONDITIONS + "[", SWIFT_FLAGS + "[")) for key in settings):
        raise _Unresolved("conditional setting")
    for token in _setting_tokens(settings.get(SWIFT_FLAGS, [])):
        if token.strip("\\\"'").startswith("-D") or ("$" in token and token not in INHERITED):
            raise _Unresolved(token)
    if SWIFT_CONDITIONS not in settings:
        return None
    tokens = _setting_tokens(settings[SWIFT_CONDITIONS])
    if any(t not in INHERITED and not SWIFT_IDENTIFIER.fullmatch(t) for t in tokens):
        raise _Unresolved(tokens)
    return tokens


def _xcconfig(repo: Repo, rel: str | None) -> dict[str, str]:
    """Assignments of an .xcconfig. KeyError when it is not in the repo; AttributeError on a line that is not an
    assignment (#include and #include? are not followed); _Unresolved when it reassigns a key the audit reads."""
    settings: dict[str, str] = {}
    for line in repo.files[rel]:
        line = line.split("//", 1)[0].strip()
        if not line:
            continue
        m = XCCONFIG_ASSIGN.fullmatch(line)
        key, value = m.group(1), m.group(2).strip().removesuffix(";").strip()
        if key in settings and key in (SWIFT_CONDITIONS, SWIFT_FLAGS):
            raise _Unresolved(key)  # a second assignment's $(inherited) means the first one
        settings[key] = value
    return settings


def _configuration_levels(repo: Repo, objects: dict, path, list_id, name: str) -> list[list[str] | None]:
    """The build settings, then the baseConfigurationReference xcconfig, of configuration name in list_id."""
    configuration_list = objects.get(list_id, {})
    if configuration_list.get("isa") != "XCConfigurationList":
        raise _Unresolved(list_id)
    found = [objects.get(c, {}) for c in configuration_list.get("buildConfigurations", [])]
    found = [c for c in found if c.get("isa") == "XCBuildConfiguration" and c.get("name") == name]
    if len(found) != 1:
        raise _Unresolved(name)  # missing, or ambiguous
    configuration = found[0]
    if "baseConfigurationReferenceAnchor" in configuration:
        raise _Unresolved("xcconfig in a synchronized folder")
    levels = [_conditions_level(configuration.get("buildSettings", {}))]
    if "baseConfigurationReference" in configuration:
        levels.append(_conditions_level(_xcconfig(repo, path(configuration["baseConfigurationReference"]))))
    return levels


def _resolve_conditions(levels: list[list[str] | None]) -> set[str]:
    """Value of the highest level that sets the conditions; $(inherited) is followed to the next one only."""
    defined = [tokens for tokens in levels if tokens is not None]
    if not defined:
        return set()  # Xcode's default: no condition
    top, below = set(defined[0]), defined[1:]
    if not top & INHERITED:
        return top
    if below and INHERITED & set(below[0]):
        raise _Unresolved("$(inherited) deeper than one level")
    return (top - INHERITED) | set(below[0] if below else ())


def _shipped_conditions(repo: Repo) -> frozenset[str] | None:
    """Swift compilation conditions in effect in any archive configuration of any shipping target of the repo's
    Xcode projects (a union: a condition set by one target counts). None when anything cannot be resolved."""
    projects = [rel for rel in repo.files if pathlib.PurePosixPath(rel).name == "project.pbxproj"]
    # An unread project, scheme or Package.swift (whose targets may compile the same file) leaves it unresolved.
    unread = {"project.pbxproj", "Package.swift"}
    if any(pathlib.PurePosixPath(r).name in unread or r.endswith(XCODE_SCHEME) for r in repo.unread):
        return None
    conditions: set[str] = set()
    shipping = 0
    try:
        configurations = _archive_configurations(repo)
        for rel in projects:
            objects = {k: o for k, o in _plist(repo.text(rel))["objects"].items() if isinstance(o, dict)}
            path = _pbx_paths(pathlib.PurePosixPath(rel).parent.parent, objects)
            project = [o for o in objects.values() if o.get("isa") == "PBXProject"]
            if len(project) != 1:
                raise _Unresolved(rel)
            for target in objects.values():
                if target.get("isa") != "PBXNativeTarget" or target.get("productType") in TEST_PRODUCT_TYPES:
                    continue
                shipping += 1
                for name in configurations:
                    levels = (_configuration_levels(repo, objects, path, target.get("buildConfigurationList"), name)
                              + _configuration_levels(repo, objects, path, project[0].get("buildConfigurationList"), name))
                    conditions |= _resolve_conditions(levels)
    except (_Unresolved, ET.ParseError, ValueError, RecursionError, KeyError, TypeError, AttributeError):
        return None
    return frozenset(conditions) if shipping else None


def c_auth04(c: Ctx):
    hits, declared = [], {}
    for rel, n, line in c.repo.grep(r"AxeptioEnvironment\.Staging|staging-api\.axeptio\.tech", {".kt", ".java"}):
        window = c.repo.files[rel][max(0, n - 4):n]
        found = _source_set(rel)
        if found and found[0] not in declared:
            declared[found[0]] = _declared_not_shipped(c.repo, found[0])
        if _not_shipped(rel) or (found and found[1] in declared[found[0]]):
            continue
        if not any(re.search(r"(?<!!)BuildConfig\.DEBUG(?!\s*==\s*false)", w) for w in window):
            hits.append((rel, n, line))
    swift = c.repo.grep(r"(environment|AxeptioEnvironment)[^\n]*\.staging\b|staging-api\.axeptio\.tech", {".swift"})
    xcode = _ios_index(c.repo, "project.pbxproj", _xcode_targets) if swift else {}
    spm = _ios_index(c.repo, "Package.swift", _spm_targets) if swift else {}
    targets = {p: xcode.get(p, set()) | spm.get(p, set()) for p in xcode.keys() | spm.keys()}
    shipped = _shipped_conditions(c.repo) if swift else None
    for rel, n, line in swift:
        # The Xcode configuration applies only to a file an Xcode target compiles and no Swift package does.
        kinds = _membership(xcode, rel)
        own = shipped if kinds and "unknown" not in kinds and not _membership(spm, rel) else None
        if not _ios_not_shipped_guarded(c.repo.files[rel], n - 1, own) and not _ios_test_only(targets, rel):
            hits.append((rel, n, line))
    c.emit("AUTH-04", "finding" if hits else "pass", hits)


def c_manual(cid):
    return lambda c: c.emit(cid, "manual")


def c_evt07(c: Ctx):
    hits = c.repo.grep(r"/mobile/events|[\"']cookies:[a-z]", SOURCE)
    c.emit("EVT-07", "finding" if hits else "pass", hits)


def _sdk_token_literals(c: Ctx, plat):
    var = [h for h in c.repo.grep(LITERAL_VAR, SOURCE) if literal_tokens(h[2]) and "Axeptio" in c.repo.text(h[0])]
    if plat == "android":
        hits = [h for h in c.repo.grep(r"^\s*token\s*=\s*\"[^\"<]", {".kt", ".java"}) if "AxeptioSDK" in c.repo.text(h[0])]
        hits += c.repo.grep(r"(?i)^\s*axeptio\w*token\s*=\s*\S{8,}", {".properties"})
        hits += c.repo.grep(r"(?i)buildConfigField\(\s*\"String\"\s*,\s*\"\w*token\w*\"\s*,\s*\"\\\"[^\"\\$<]{8,}", {".kts", ".gradle"})
        hits += c.repo.grep(r"(?i)<string name=\"\w*token\w*\">[^<@$\s]{8,}</string>", {".xml"})
        return hits + var
    hits = c.repo.grep(r"authToken:\s*\"[^\"<]", {".swift"})
    hits += c.repo.grep(r"(?i)^\s*\w*token\w*\s*=\s*[^$\s]\S{7,}", {".xcconfig"})
    for rel, lines in c.repo.files.items():
        if rel.endswith(".plist"):
            for i, line in enumerate(lines[:-1]):
                if re.search(r"(?i)<key>\w*token\w*</key>", line) and re.search(r"<string>([^<$][^<]{7,})</string>", lines[i + 1]):
                    hits.append((rel, i + 2, lines[i + 1]))
    return hits + var


TOKEN_ARG = {"android": r"^\s*token\s*=\s*[^\"\s]", "ios": r"authToken:\s*[^\"\s]"}


def c_token(cid, plat):
    def run(c: Ctx):
        hits = _sdk_token_literals(c, plat)
        for _, _, line in hits:
            for m in re.finditer(r"\"([^\"\\]{8,})|>([^<]{8,})<|=\s*(\S{8,})\s*$", line):
                c.secrets.add(m.group(1) or m.group(2) or m.group(3))
        if hits:
            c.emit(cid, "finding", hits)
        elif c.repo.has(TOKEN_ARG[plat], SOURCE):
            c.emit(cid, "pass")
        else:
            c.emit(cid, "manual", evidence="token argument not found; check where the bearer token comes from")
    return run


TYPE_ARGS = r"<(?:[^<>]|<(?:[^<>]|<[^<>]*>)*>)*>"
CHAR_LITERAL = re.compile(r"'(?:\\.|[^'\\\n])*'")
INSTANCE_KINDS = {"class", "interface", "enum"}
KOTLIN_NOISE = re.compile(r"""
    \"\"\"[\s\S]*?\"\"\"
  | "(?:\\.|[^"\\\n])*"
  | '(?:\\.|[^'\\\n])*'
  | //[^\n]*
  | /\*
""", re.VERBOSE)
KOTLIN_DECL = re.compile(rf"\bfun\s+(?:{TYPE_ARGS}\s*)?(?:(?P<recv>[\w<>?,. ]+)\.)?(?P<fun>\w+|`[^`\n]+`)(?=\s*\()"
                         r"|\b(?P<okind>class|interface|object)\s+(?P<owner>\w+)|\b(?:(?P<comp>companion)\s+)?(?P<anon>object)\b"
                         r"|\b(?P<prop>(?:val|var)\b|init\b(?=\s*\{)|constructor\b(?=\s*\())|[{}()=;\n]")
RECEIVER_LAMBDA = re.compile(r"\b(?:apply|run|with\s*\([^()]*\))\s*$")
CALL_TYPE_ARGS = re.compile(r"<(?:[\w\s,.?*]|<(?:[\w\s,.?*]|<[\w\s,.?*]*>)*>)*>")
JAVA_DECL = re.compile(r"\b(?P<okind>class|interface|enum)\s+(?P<owner>\w+)|\bnew\s+(?P<anon>[\w.]+)(?:<[^>]*>)?(?=\s*\()"
                       r"|\b[\w<>\[\]]+\s+(?P<fun>\w+)(?=\s*\()|[{}()=;\n]")
CALL = re.compile(rf"""
    (?: (?P<q>(?:\w+(?:\?|!!)?\.)+) | (?P<dot>\.) )?
    (?P<name>\b\w+|`[^`\n]+`) \s* (?:{TYPE_ARGS})? (?P<open>[({{])
  | ::(?P<ref>\w+|`[^`\n]+`)
""", re.VERBOSE)


@dataclass(eq=False)
class Decl:
    kind: str
    name: str | None
    depth: int
    paren: int
    at: int
    parent: Decl | None
    body_end: int
    opened: bool = False
    expr: bool = False
    body_start: int | None = None
    okind: str | None = None
    recv: str | None = None
    params: list[str] | None = None


def _args(text, i, angles=False):
    depth, start, parts, j = 0, i + 1, [], i - 1
    while j + 1 < len(text):
        j += 1
        ch = text[j]
        generic = ch == "<" and not angles and re.match(r"\w", text[j - 1]) and CALL_TYPE_ARGS.match(text, j)
        if generic:
            j = generic.end() - 1
        elif ch in "([{" or angles and ch == "<":
            depth += 1
        elif ch in ")]}" or angles and ch == ">" and text[j - 1] != "-":
            depth -= 1
            if not depth:
                return [part for part in parts + [text[start:j]] if part.strip()], j + 1
        elif ch == "," and depth == 1:
            parts, start = parts + [text[start:j]], j + 1
    return [part for part in parts if part.strip()], len(text)


def _fits(f, nargs):
    if nargs is None or f.params is None:
        return True
    spread = any("vararg" in p or "..." in p for p in f.params)
    required = sum("=" not in p and "vararg" not in p and "..." not in p for p in f.params)
    return required <= nargs and (spread or nargs <= len(f.params))


def _template_end(text, k):
    depth = 1
    while k < len(text):
        lit = CHAR_LITERAL.match(text, k) if text[k] == "'" else None
        if text[k] == '"':
            k = _string_end(text, k)
        elif lit:
            k = lit.end()
        else:
            depth += {"{": 1, "}": -1}.get(text[k], 0)
            k += 1
            if not depth:
                return k
    return None


def _string_end(text, i):
    j = i + 1
    while j < len(text) and text[j] not in '"\n':
        k = _template_end(text, j + 2) if text.startswith("${", j) else None
        j = k or j + (2 if text[j] == "\\" else 1)
    return j + 1 if text[j:j + 1] == '"' else j


def _blank_string(s):
    out, j = [], 0
    while j < len(s):
        k = _template_end(s, j + 2) if s.startswith("${", j) else None
        step = k - j if k else 2 if s[j] == "\\" and s[j + 1:j + 2] not in ("", "\n") else 1
        out.append("  " + _blank_kotlin(s[j + 2:k - 1]) + " " if k else re.sub(r"[^\n]", " ", s[j:j + step]))
        j += step
    return "".join(out)


def _blank_kotlin(text, nested=True):
    out, pos = [], 0
    while m := KOTLIN_NOISE.search(text, pos):
        end = _string_end(text, m.start()) if nested and m.group(0)[0] == '"' and m.group(0)[:3] != '"""' else m.end()
        level = 1 if m.group(0) == "/*" else 0
        while level and end < len(text):
            step = text[end:end + 2]
            opens = nested and step == "/*"
            level += 1 if opens else -1 if step == "*/" else 0
            end += 2 if opens or step == "*/" else 1
        keep = m.start() + (m.group(0)[0] in "\"'")
        body = _blank_string(text[keep:end]) if nested and m.group(0)[0] == '"' else re.sub(r"[^\n]", " ", text[keep:end])
        out += [text[pos:keep], body]
        pos = end
    return "".join(out) + text[pos:]


def _scan(text, java):
    stack, seen, depth, paren = [], [], 0, 0
    for m in (JAVA_DECL if java else KOTLIN_DECL).finditer(text):
        tok = m.group(0)
        top = stack[-1] if stack else None
        if m.groupdict().get("prop"):
            while stack and not stack[-1].opened and stack[-1].kind == "fun" and paren == stack[-1].paren:
                stack.pop().body_end = m.start()
        elif m.group("fun") or m.group("owner") or m.group("anon"):
            while stack and not stack[-1].opened:
                stack.pop()
            top = stack[-1] if stack else None
            if java and m.group("fun") and not (top and top.kind == "owner" and depth == top.depth + 1):
                continue
            key = "fun" if m.group("fun") else "owner" if m.group("owner") else "anon"
            okind = m.group("okind") or ("companion" if m.groupdict().get("comp") else None)
            params = _args(text, text.index("(", m.end(key)), angles=True)[0] if key == "fun" else None
            stack.append(Decl("fun" if key == "fun" else "owner", m.group("fun") or m.group("owner"), depth, paren,
                              m.start(key), top, len(text), okind=okind, recv=m.groupdict().get("recv"), params=params))
            seen.append(stack[-1])
        elif tok == "{":
            depth += 1
            if top and not top.opened and paren == top.paren:
                top.opened, top.body_start = True, m.start()
        elif tok == "}":
            depth -= 1
            while stack and (depth <= stack[-1].depth if stack[-1].opened else depth < stack[-1].depth):
                stack.pop().body_end = m.start()
        elif tok in "()":
            paren += 1 if tok == "(" else -1
        elif tok == "=":
            if top and not top.opened and paren == top.paren:
                top.expr, top.body_start = True, m.start()
        elif top and not top.opened and (top.expr and text[top.body_start + 1:m.start()].strip()
                                         or tok == ";" and paren == top.paren):
            stack.pop().body_end = m.start()
    return stack, seen


def _enclosing_fun(text, java):
    stack, _ = _scan(text, java)
    funs = [e for e in stack if e.kind == "fun"]
    return funs[-1] if funs else None


def _named_owner(e):
    while e.parent and e.parent.okind == "companion":
        e = e.parent
    return e.parent.name if e.parent else None


def _in_receiver_lambda(text, start, at):
    depth = 0
    for k in range(at - 1, start, -1):
        if text[k] in "{}" and (depth or text[k] == "}"):
            depth += 1 if text[k] == "}" else -1
        elif text[k] == "{":
            return bool(RECEIVER_LAMBDA.search(text, max(start, k - 120), k))
    return False


def _instance_of(text, q, prefix, owner):
    if q == "?":
        return bool(re.search(rf"(?:\b{owner}|\bget\s*<\s*{owner}\s*>)\s*\([^()]*\)\s*$", prefix))
    parts = q.split(".")[:-1]
    parts = parts[1:] if parts[0] == "this" else parts
    if len(parts) != 1:
        return False
    recv = parts[0]
    typed = re.search(rf"\b{recv}\s*(?::|=|by\s+lazy\s*\{{)\s*(?:get\s*<\s*)?([A-Z]\w*)", text)
    return recv[:1].islower() and recv != "super" and (not typed or typed.group(1) == owner)


def _visible(f, caller, q, text, prefix):
    if not f.parent:
        receiver = q == "?" or q.split(".")[0] in ("this", "super")
        return f.recv is not None or not receiver and all(s[:1].islower() for s in q.split(".")[:-1])
    q = "" if q == "this." else q
    if q:
        return (_named_owner(f) in q.split(".")
                or f.parent.okind in INSTANCE_KINDS and _instance_of(text, q, prefix, f.parent.name))
    scope = []
    while caller:
        scope, caller = scope + [caller], caller.parent
    return any(f.parent is a or f.parent.okind == "companion" and f.parent.parent is a for a in scope)


def _reached(text, app_at, java):
    seen = _scan(text, java)[1]
    funs = [e for e in seen if e.kind == "fun"]
    decls = {e.at for e in seen}
    bodies, calls = [e for e in seen if e.body_start is not None], {}
    for m in CALL.finditer(text):
        at = m.start("name") if m.group("name") else m.start("ref")
        q = (m.group("q") or ("?" if m.group("dot") else "")).replace("?.", ".").replace("!!.", ".")
        nargs = None
        if m.group("open") == "(":
            args, end = _args(text, m.start("open"))
            nargs = len(args) + bool(re.match(r"\s*\{", text[end:]))
        elif m.group("open"):
            nargs = 1
        if at not in decls:
            inner = max((e for e in bodies if e.body_start < at < e.body_end), key=lambda e: e.body_start, default=None)
            in_receiver = not q and inner is not None and _in_receiver_lambda(text, inner.body_start, m.start())
            calls.setdefault(inner, []).append((m.group("name") or m.group("ref"), q,
                                                text[max(0, m.start() - 200):m.start()], nargs, in_receiver))
    reached = [e for e in funs if e.name == "onCreate" and e.params == [] and e.parent and e.parent.at == app_at]
    done, made = set(reached), []
    for e in reached:
        for name, q, prefix, nargs, in_receiver in calls.get(e, []):
            made.append((name, q, prefix, nargs, in_receiver))
            for f in funs:
                if f.name == name and f not in done and _fits(f, nargs) and _visible(f, e, q, text, prefix):
                    done.add(f)
                    reached.append(f)
    return reached, made


def _reaches_in_app_file(reached, target):
    return any(r.at == target.at for r in reached)


def _reaches_in_other_file(made, target, text):
    return any(name == target.name and _fits(target, nargs)
               and (_visible(target, None, q, text, prefix) if q else not target.parent or in_receiver)
               for name, q, prefix, nargs, in_receiver in made)


def c_and02(c: Ctx):
    texts = _android_texts(c)
    inits = [(rel, n, line) for rel, n, line in c.repo.grep(r"AxeptioSDK\.initialize\(", {".kt", ".java"})
             if "AxeptioSDK.initialize(" in texts[rel].split("\n")[n - 1]]
    if not inits:
        c.absent("AND-02", "AxeptioSDK.initialize", r"AxeptioSDK")
        return
    if len(inits) > 1:
        c.emit("AND-02", "finding", inits)
        return
    rel, n, _ = inits[0]
    lines = texts[rel].split("\n")
    at = sum(len(line) + 1 for line in lines[:n - 1]) + lines[n - 1].index("AxeptioSDK.initialize(")
    target = _enclosing_fun(texts[rel][:at], rel.endswith(".java"))
    apps = c.repo.grep(r"class\s+(\w+)\s*(?::\s*Application\(\)|extends\s+Application\b)", {".kt", ".java"})
    ok = False
    for app_rel, app_n, app_line in apps:
        decl = re.search(r"class\s+(\w+)", app_line)
        if not target or not c.repo.has(rf"android:name=\"[\w.]*\.?{decl.group(1)}\"", {".xml"}):
            continue
        app_lines = texts[app_rel].split("\n")
        app_at = sum(len(line) + 1 for line in app_lines[:app_n - 1]) + decl.start(1)
        reached, made = _reached(texts[app_rel], app_at, app_rel.endswith(".java"))
        if app_rel == rel:
            ok = ok or _reaches_in_app_file(reached, target)
        else:
            ok = ok or _reaches_in_other_file(made, target, texts[app_rel])
    c.emit("AND-02", "pass" if ok else "finding", inits)


def c_and03(c: Ctx):
    shows = c.repo.grep(r"showConsentFlow\(", SOURCE)
    if not shows:
        c.absent("AND-03", "showConsentFlow", r"AxeptioSDK\.initialize")
    elif not any(c.repo.has(r"consentStatusFlow", files={rel}) and c.repo.has(r"repeatOnLifecycle", files={rel})
                 and _near(c, rel, n, r"shouldDisplayConsents", before=5, after=0)
                 for rel, n, _ in shows):
        c.emit("AND-03", "finding", shows[:1])
    else:
        c.emit("AND-03", "pass")


def c_service(cid, rx):
    def run(c: Ctx):
        hits = c.repo.grep(rx, SOURCE)
        c.emit(cid, "manual", evidence=clean(hits[0][2]) if hits else "(default) Brands")
    return run


KT_FUN = r"\bfun\s+(\w+)"
SWIFT_FUNC = r"\bfunc\s+(\w+)"


def _near(c: Ctx, rel, n, rx, before, after) -> bool:
    return any(re.search(rx, l) for l in c.repo.files[rel][max(0, n - 1 - before):n + after])


def _init_helpers(c: Ctx, init_rx, fn_rx) -> set:
    """Names of the functions that call initialize, so a retry through a helper counts."""
    names = set()
    for rel, n, _ in c.repo.grep(init_rx, SOURCE):
        found = [m.group(1) for l in c.repo.files[rel][:n] for m in [re.search(fn_rx, l)] if m]
        if found:
            names.add(found[-1])
    return names


def _retries(c: Ctx, hit, init_rx, fn_rx) -> bool:
    rel, n, _ = hit
    window = c.repo.files[rel][n - 1:n + 6]
    calls = [init_rx] + [rf"(?<!fun )(?<!func )\b{h}\(" for h in _init_helpers(c, init_rx, fn_rx)]
    return any(re.search(rx, l) for l in window for rx in calls)


# native-android#retry-after-configfetchfailed. Every pattern runs on code with comments and strings blanked,
# and each one matches the guide's structure, not a bare token.
_AND05_COUNTER = r"(?:this\.)?\w*(?i:attempt|retr(?:y|ies)|tries)\w*(?:\.get\(\)|\.value)?"
_AND05_MAX = r"(?:\w*(?i:max)\w*|[A-Z][A-Z0-9_]*|\d+)"
AND05_GATE = re.compile(r"""
    \bif \s*\(\s* (?:
        (?P<kotlin> [\w.]+ \s* !is \s+ (?:[\w.]+\.)? AxeptioError \s*\.\s* Network )      # e !is AxeptioError.Network
      | (?P<java> ! \s*\(\s* [\w.]+ \s+ instanceof \s+ (?:[\w.]+\.)? AxeptioError \s*\.\s* Network \s*\) )
    ) \s*\)                                                                            # then exits early
""", re.X)
AND05_CAP = re.compile(r"""
    \bif \s*\(\s* (?:
        (?P<counter> COUNTER ) \s* (?: >= | > | == ) \s* (?P<max> MAX )             # attempts >= maxAttempts
      | (?P<max_first> MAX ) \s* (?: <= | < | == ) \s* (?P<counter_last> COUNTER )   # MAX_ATTEMPTS <= attempts
    ) \s*\)                                                                            # then exits early
""".replace("COUNTER", _AND05_COUNTER).replace("MAX", _AND05_MAX), re.X)
# `when (error) { … }`: see _and05_when_gate.
AND05_WHEN = re.compile(r"\b when \s*\(\s* [\w.]+ \s*\) \s* (?P<open> \{ )", re.X)
AND05_BACKOFF = re.compile(r"\b delay \s*\( | \.postDelayed \s*\( | \b Thread \s*\.\s* sleep \s*\(", re.X)
AND05_VALIDATED = re.compile(r"\b NET_CAPABILITY_VALIDATED \b", re.X)
AND05_CALLBACK = re.compile(r"\b (?P<register> registerDefaultNetworkCallback | registerNetworkCallback | requestNetwork ) \s*\(", re.X)
AND05_WHILE = re.compile(r"\b while \s* (?P<cond> \( )", re.X)
AND05_SHUTDOWN = re.compile(r"\b AxeptioSDK \s*\.\s* shutdown \s*\(", re.X)
AND05_INIT = re.compile(r"\b AxeptioSDK \s*\.\s* initialize \s*\(", re.X)
AND05_SYNC = re.compile(r"\b NotInitialized \b", re.X)


AND05_HEADER = re.compile(r"(?:\belse\s+)?\b(?:if|for|while)\s*(?P<open>\()")


def _and05_open(statement) -> bool:
    """The statement continues on the next line: a control header without its body, or a dangling `else`."""
    if re.search(r"\belse$", statement):
        return True
    m = AND05_HEADER.match(statement)
    if not m:
        return False
    rest = statement[_args(statement, m.start("open"))[1]:].strip()
    return not rest or _and05_open(rest)


def _and05_statements(body) -> list[str]:
    """The statements of a block body, split at depth 0 only; a header and the line it governs are one statement."""
    statements, depth, start = [], 0, 0
    for k, ch in enumerate(body + "\n"):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif not depth and ch in ";\n":
            part = body[start:k].strip()
            start = k + 1
            if not part:
                continue
            if statements and _and05_open(statements[-1]):
                statements[-1] += " " + part
            else:
                statements.append(part)
    return statements


def _and05_exits(code, i) -> bool:
    """The code from i ends in an unconditional `return`: a bare statement or the last one of its `{ }` block."""
    body = _and05_body(code, i).strip()
    if body.startswith("{"):
        body = body[1:-1]
    statements = _and05_statements(body)
    return bool(statements) and re.fullmatch(r"return(?:@\w+)?", statements[-1]) is not None


def _and05_branches(code, open_at) -> list[tuple[str, int]]:
    """The top-level branches of the `when` block opened at open_at: (condition, index of its body)."""
    end = _args(code, open_at)[1] - 1
    branches, i = [], open_at + 1
    while True:
        arrow = re.compile(r"->").search(code, i, end)
        if not arrow:
            return branches
        condition = code[i:arrow.start()].strip(" \t\n;")
        branches.append((condition, arrow.end()))
        i = _and05_span(code, arrow.end())[1]


AND05_NETWORK = r"(?:[\w.]+\.)?AxeptioError\s*\.\s*Network"


def _and05_when_gate(code) -> bool:
    """A `when (error)` that lets only AxeptioError.Network through.

    Either its first branch is `!is AxeptioError.Network` and exits, or one branch is `is AxeptioError.Network`
    alone and every other branch, an `else` among them, exits. First match wins, so a branch before the negative
    one, or a second condition next to Network, lets that error through to the retry.
    """
    for m in AND05_WHEN.finditer(code):
        branches = _and05_branches(code, m.start("open"))
        if not branches:
            continue
        first, body = branches[0]
        if re.fullmatch(r"!is\s+" + AND05_NETWORK, first) and _and05_exits(code, body):
            return True
        network = [b for b in branches if re.fullmatch(r"is\s+" + AND05_NETWORK, b[0])]
        others = [b for b in branches if b not in network]
        if network and any(c == "else" for c, _ in others) and all(_and05_exits(code, at) for _, at in others):
            return True
    return False


def _and05_early_exit(rx):
    """An `if` whose test matches rx and whose body ends in `return`, braced or not."""
    return lambda code: any(_and05_exits(code, m.end()) for m in rx.finditer(code))


# Before AxeptioSDK.shutdown(): what the retry must do first, and what its absence costs.
RETRY_POLICY = (
    (lambda code: _and05_early_exit(AND05_GATE)(code) or _and05_when_gate(code),
     "no AxeptioError.Network early exit before the retry"),
    (_and05_early_exit(AND05_CAP), "no attempt limit before the retry"),
    (AND05_BACKOFF.search, "no backoff delay before the retry"),
    (AND05_VALIDATED.search, "no validated-network wait before the retry"),
)


def _android_texts(c: Ctx) -> dict:
    """Kotlin and Java sources with comments and string contents blanked, so only code counts (as AND-02)."""
    return {rel: _blank_kotlin("\n".join(lines), not rel.endswith(".java"))
            for rel, lines in c.repo.files.items() if rel.endswith((".kt", ".java"))}


def _kt_bodies(texts: dict) -> dict:
    """(file, function name) -> its lines, from its name to the end of its body (Kotlin scanner of AND-02).

    From the name, not body_start: an expression body with a trailing lambda (`= f(x) { }`)
    starts its scanned body at the lambda, after the call that matters.
    Keyed by file, so a same-named function elsewhere does not lend its lines.
    """
    bodies: dict[tuple[str, str], list[str]] = {}
    for rel, text in texts.items():
        for e in _scan(text, rel.endswith(".java"))[1]:
            if e.kind == "fun" and e.body_start is not None:
                bodies.setdefault((rel, e.name), []).extend(text[e.at:e.body_end].split("\n"))
    return bodies


# A call: `f(`, `f {` (trailing lambda) or `f<T>(`; a declaration `fun f(` is not one.
KT_CALL = re.compile(r"(?<!fun )(?<![\w>])(\w+)\s*(?:<[\w\s.,?<>*]*>)?\s*[({]")


def _reach(lines, rel, bodies, seen=None) -> list[str]:
    """The lines, each followed by the bodies of the local functions it calls, transitively and in call order.

    A call resolves only to a function of the same file: without types, a same-named function of another file
    (`Uploader.guard()` for `uploader.guard()`) may be any class's, so it never lends its policy.
    """
    seen = set() if seen is None else seen
    out = []
    for line in lines:
        out.append(line)
        for name in KT_CALL.findall(line):
            key = (rel, name)
            if key in bodies and key not in seen:
                seen.add(key)
                out.extend(_reach(bodies[key], rel, bodies, seen))
    return out


def _and05_span(text, i) -> tuple[int, int]:
    """Where the code from i starts and ends: a `{ }` block, or one expression up to the end of its statement."""
    j = len(text) - len(text[i:].lstrip(" \t"))
    if text[j:j + 1] == "{":
        return j, _args(text, j)[1]
    depth = 0
    for k in range(j, len(text)):
        ch = text[k]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                return j, k
        elif not depth and (ch in "\n;" or re.match(r"\belse\b", text[k:]) and not re.match(r"\w", text[k - 1])):
            return j, k
    return j, len(text)


def _and05_body(text, i) -> str:
    """The code from i: a `{ }` block, or one expression up to the end of its statement."""
    j, k = _and05_span(text, i)
    return text[j:k]


def _and05_handler(text, at) -> str | None:
    """The code a ConfigFetchFailed handler runs: its `when` branch, or the body of the `if` it is tested in."""
    end = at + len("ConfigFetchFailed")
    arrow = re.match(r"[^\n(){};]*?->", text[end:])
    if arrow:
        return _and05_body(text, end + arrow.end())
    for m in reversed(list(re.finditer(r"\bif\s*\(", text[:at]))):
        close = _args(text, m.end() - 1)[1]
        if close > end:
            return _and05_body(text, close)
    return None


# A NetworkCallback method that sees the network change, and the calls that let a waiting retry go on.
AND05_ON_NETWORK = re.compile(r"""
    \b (?:fun|void) \s+ on(?:Available|CapabilitiesChanged|LinkPropertiesChanged|BlockedStatusChanged) \s* (?P<args> \( )
""", re.X)
AND05_RESUME = re.compile(r"""
    (?: (?P<recv> \w+ ) \s* \?? \. \s* )? \b (?P<call> resume|resumeWith|trySend|send|offer|complete|countDown ) \s* (?P<args> \( )
""", re.X)
# The waiting primitive each non-continuation call releases. `send`, `offer` and `complete` are generic names
# (`analytics.send(…)`): they release the retry only on a receiver the file declares as that primitive.
AND05_PRIMITIVE = {"trySend": r"(?:Send)?Channel", "send": r"(?:Send)?Channel", "offer": r"(?:Send)?Channel",
                   "complete": r"CompletableDeferred", "countDown": r"CountDownLatch"}


def _and05_declared(decls, name, kind) -> bool:
    """name is declared as a kind: Kotlin `val name: Kind…`, `val name = Kind(…)`, or Java `Kind<…> name`."""
    n = re.escape(name)
    return re.search(rf"\b(?:val|var)\s+{n}\s*(?::[^=\n]*\b{kind}\b|=\s*{kind}\b)"
                     rf"|\b{kind}\s*(?:<[^<>\n]*>)?\s+{n}\b", decls) is not None


# A flow builder whose producer scope owns a bare `trySend`/`send`/`offer`.
AND05_FLOW = re.compile(r"\b (?:callbackFlow|channelFlow) \s* (?:<[^<>\n]*>)? \s* (?P<open> \{ )", re.X)


def _and05_in_flow(code, at) -> bool:
    """The code at `at` sits in the block of a `callbackFlow { }` or `channelFlow { }`."""
    return any(m.start("open") < at < _args(code, m.start("open"))[1] for m in AND05_FLOW.finditer(code, 0, at))


def _and05_resumes(decls, flow=False):
    """Whether a piece of code lets the waiting retry go on, given the code its receivers are declared in.

    A continuation's `resume`/`resumeWith`; a `send`/`complete`/`countDown` on a Channel, CompletableDeferred or
    CountDownLatch of the file; a bare `trySend`/`send`/`offer` when flow says the registration sits in a
    `callbackFlow`/`channelFlow` block, never because some other flow appears in the file.
    """
    def resumes(code, pos=0) -> bool:
        for m in AND05_RESUME.finditer(code, pos):
            kind = AND05_PRIMITIVE.get(m["call"])
            if kind is None:
                return True
            if m["recv"] is None:
                if flow and m["call"] in ("trySend", "send", "offer"):
                    return True
            elif _and05_declared(decls, m["recv"], kind):
                return True
        return False
    return resumes


def _and05_validators(bodies, rel, text="") -> dict:
    """The functions of rel that read NET_CAPABILITY_VALIDATED, directly or through one another, each with the
    receiver type of its extension (`fun NetworkCapabilities?.isValidated()`), or None for a plain function."""
    own = {name: "\n".join(lines) for (r, name), lines in bodies.items() if r == rel}
    names: set = set()
    grew = True
    while grew:
        grew = False
        for name, body in own.items():
            if name not in names and (AND05_VALIDATED.search(body)
                                      or any(n in names for n in KT_CALL.findall(body))):
                names.add(name)
                grew = True
    receivers = {}
    for name in names:
        ext = re.search(rf"\bfun\s+(?:<[^>\n]*>\s*)?(?P<type>[\w.]+)(?:<[^>\n]*>)?\??\s*\.\s*{re.escape(name)}\s*\(", text)
        receivers[name] = ext["type"].rsplit(".", 1)[-1] if ext else None
    return receivers


# A NetworkCallback object literal: Kotlin `object : ConnectivityManager.NetworkCallback() {`, Java `new …() {`.
AND05_CALLBACK_OBJECT = r"(?:object\s*:\s*|new\s+)?[\w.]*NetworkCallback\s*\(\s*\)\s*(?P<open>\{)"


def _and05_registered(code) -> list[tuple[str, int]]:
    """The bodies of the callback objects passed to a registration call, inline or through the variable they are
    assigned to, each with where its registration starts."""
    bodies = []
    for m in AND05_CALLBACK.finditer(code):
        args, close = _args(code, m.end() - 1)
        inline = re.compile(AND05_CALLBACK_OBJECT).search(code, m.end(), close)
        opens = [inline.start("open")] if inline else []
        for arg in args:
            name = re.fullmatch(r"\s*(?:this\s*\.\s*)?(\w+)\s*", arg)
            if name:
                opens += _and05_assigned(code, name.group(1), m.start())
        bodies += [(code[o:_args(code, o)[1]], m.start()) for o in opens]
    return bodies


def _and05_assigned(code, name, at) -> list[int]:
    """Where the object assigned to name opens: the nearest assignment before at whose block still encloses at.

    A later assignment is another value. A declaration in a block closed before at is another variable, but a
    plain reassignment there (`run { callback = … }`) may replace the object: the registered object is unknown.
    When the nearest assignment is not a callback object (`callback = other`), it is unknown too.
    """
    for d in reversed(list(re.finditer(rf"(?<![\w.])(?:this\s*\.\s*)?\b{name}\s*(?::\s*[\w.?<>]+\s*)?=(?!=)\s*", code[:at]))):
        depth = 0
        for ch in code[d.start():at]:
            depth += (ch == "{") - (ch == "}")
            if depth < 0:
                break
        if depth < 0:
            if AND05_DECLARATION.search(code, max(0, d.start() - 200), d.start()):
                continue
            return []
        obj = re.compile(AND05_CALLBACK_OBJECT).match(code, d.end())
        return [obj.start("open")] if obj else []
    return []


# What makes an assignment a declaration: Kotlin `val`/`var`, or a Java type (`final NetworkCallback cb =`).
AND05_DECLARATION = re.compile(r"(?:\b(?:val|var)|(?<![\w.])[A-Z][\w.]*(?:<[^<>\n]*>)?)\s+$")


def _and05_positive(cond, read) -> bool:
    """The operand holding the read is true when the network is validated: no `!` before it, no `== false` or
    `!= true` after it, no `false ==` or `true !=` before it."""
    before = re.split(r"&&|\|\|", cond[:read.start()])[-1]
    after = re.split(r"&&|\|\|", cond[read.end():])[0]
    negated = re.search(r"!(?!=)", before) is not None
    compared = [(m.group(1), m.group(2)) for m in [re.search(r"(==|!=)\s*(true|false)\b", after)] if m]
    # `before` ends inside the read's receiver (`caps.hasCapability(`): the literal is the last comparison in it.
    compared += [(m.group(2), m.group(1)) for m in [re.search(r"\b(true|false)\s*(==|!=)(?!.*(?:==|!=))", before, re.S)] if m]
    for op, literal in compared:
        if (op == "==") != (literal == "true"):
            negated = not negated
    return not negated


def _and05_guarded(body, reads, resumes) -> bool:
    """A resume reached only on a validated network.

    Either inside an `if` whose condition requires the validated read (`v && …`, never `v || …`), or after an
    `if` that returns whenever the read fails (`!v || …`, never `!v && …`).
    """
    for m in re.finditer(r"\bif\s*(?P<cond>\()", body):
        parts, close = _args(body, m.start("cond"))
        cond = "".join(parts)
        read = reads.search(cond)
        if not read:
            continue
        if _and05_positive(cond, read):
            if "||" not in cond and resumes(_and05_body(body, close)):
                return True
        elif "&&" not in cond and _and05_exits(body, close) and resumes(body, _and05_span(body, close)[1]):
            return True
    return False


def _and05_typed(code, params, kind) -> list[str]:
    """The names typed kind: a parameter of the handler (`caps: Kind`, `Kind c`), a variable declared with that
    type, or, for NetworkCapabilities, one assigned from getNetworkCapabilities(…)."""
    k = re.escape(kind)
    names = re.findall(rf"(\w+)\s*:\s*{k}\b", params) + re.findall(rf"\b{k}\s+(\w+)", params)
    names += re.findall(rf"\b(?:val|var)\s+(\w+)\s*:\s*{k}\b", code)
    if kind == "NetworkCapabilities":
        names += re.findall(r"\b(?:val|var)\s+(\w+)\s*(?::[^=\n]*)?=[^\n]*\bgetNetworkCapabilities\s*\(", code)
    return sorted(set(names))


def _and05_reads(code, params, validators) -> re.Pattern:
    """A validated read in a handler: NET_CAPABILITY_VALIDATED, a plain helper of the file that reads it, or an
    extension helper called on a receiver of its type (`caps.isValidated()`, never `status.isValidated()`)."""
    alts = [AND05_VALIDATED.pattern]
    kinds = validators if isinstance(validators, dict) else dict.fromkeys(validators)
    for name, kind in sorted(kinds.items()):
        call = rf"{re.escape(name)}\s*\("
        if kind is None:
            alts.append(rf"(?<![\w]){call}")
            continue
        receivers = [rf"(?<![\w.]){re.escape(n)}" for n in _and05_typed(code, params, kind)]
        if kind == "NetworkCapabilities":
            receivers.append(r"\bgetNetworkCapabilities\s*\([^()]*\)")
        if receivers:
            alts.append(rf"(?:{'|'.join(receivers)})\s*!*\??\.\s*{call}")
    return re.compile("|".join(f"(?:{a})" for a in alts), re.X)


def _and05_callback_waits(code, validators=frozenset(), text="") -> bool:
    """A registered network callback whose handler resumes the retry only once the network is validated.

    The read is NET_CAPABILITY_VALIDATED or a call to a function of the file that reads it. The handler must
    belong to a callback object passed to the registration, and the read must guard its resume: a handler
    that resumes on any network, or reads the state without acting on it, lets the retry run offline. The
    resume must release a waiting primitive, declared in code or in the file's text.
    """
    for callback, at in _and05_registered(code):
        resumes = _and05_resumes(code + "\n" + text, _and05_in_flow(code, at))
        for m in AND05_ON_NETWORK.finditer(callback):
            after = _args(callback, m.start("args"))[1]
            reads = _and05_reads(code, callback[m.start("args"):after], validators)
            rest = re.match(r"\s*(?::\s*Unit\s*)?=?", callback[after:])
            if _and05_guarded(_and05_body(callback, after + rest.end()), reads, resumes):
                return True
    return False


def _and05_waits(code, validators=frozenset(), text="") -> bool:
    """A wait until the network is validated: a network callback that checks validation before resuming,
    or a loop whose condition reads the validated state."""
    if _and05_callback_waits(code, validators, text):
        return True
    return any(re.search(r"(?i)validated", "".join(_args(code, m.start("cond"))[0])) for m in AND05_WHILE.finditer(code))


def _and05_missing(code, validators=frozenset(), text="") -> list[str] | None:
    """The policy steps the retry lacks, or None when it does not call AxeptioSDK.shutdown() then initialize()."""
    down = AND05_SHUTDOWN.search(code)
    if not down or not AND05_INIT.search(code, down.end()):
        return None
    before = code[:down.start()]
    missing = [why for holds, why in RETRY_POLICY if not holds(before)]
    if AND05_VALIDATED.search(before) and not _and05_waits(before, validators, text):
        missing.append("one-shot network check, no wait until validated")
    sync = AND05_SYNC.search(code, down.end())
    if not (sync and AND05_INIT.search(code, sync.end())):
        missing.append("no wait for NotInitialized between shutdown() and initialize()")
    return missing


def c_and05(c: Ctx):
    texts = _android_texts(c)
    bodies = _kt_bodies(texts)
    hits, bad = [], {}
    for rel, text in sorted(texts.items()):
        for m in re.finditer(r"\bConfigFetchFailed\b", text):
            start = text.rfind("\n", 0, m.start()) + 1
            if re.match(r"\s*import\b", text[start:]):
                continue
            n = text.count("\n", 0, m.start()) + 1
            hit = (rel, n, c.repo.files[rel][n - 1])
            hits.append(hit)
            scope = _and05_handler(text, m.start())
            if scope is None:
                bad.setdefault(rel, []).append((hit, "ConfigFetchFailed outside a `when` branch or `if` test: no retry traced"))
                continue
            missing = _and05_missing("\n".join(_reach(scope.split("\n"), rel, bodies)),
                                     _and05_validators(bodies, rel, text), text)
            if missing is None:
                bad.setdefault(rel, []).append((hit, "ConfigFetchFailed without AxeptioSDK.shutdown() then initialize()"))
            elif missing:
                bad.setdefault(rel, []).append((hit, "ConfigFetchFailed retry: " + "; ".join(missing)))
    if not hits:
        c.absent("AND-05", "ConfigFetchFailed handling", r"consentStatusFlow", r"AxeptioSDK\.initialize")
    elif not bad:
        c.emit("AND-05", "pass")
    else:
        for rel, items in sorted(bad.items()):
            c.emit("AND-05", "finding", [h for h, _ in items], evidence=" | ".join(dict.fromkeys(e for _, e in items)))


def c_ios06(c: Ctx):
    hits = c.repo.grep(r"\.configFetchFailed", {".swift"})
    if not hits:
        c.absent("IOS-06", ".configFetchFailed handling", r"Axeptio\.shared\.initialize")
    elif any(_retries(c, h, r"Axeptio\.shared\.initialize\(", SWIFT_FUNC) for h in hits):
        c.emit("IOS-06", "pass")
    else:
        c.emit("IOS-06", "finding", hits[:1], evidence=".configFetchFailed without initialize() retry")


def c_clear(cid):
    def run(c: Ctx):
        outs = c.repo.grep(SIGN_OUT, SOURCE)
        if not outs:
            c.emit(cid, "na", reason="no-sign-out")
        elif c.repo.has(r"clearConsentData\(", SOURCE):
            c.emit(cid, "pass")
        else:
            c.emit(cid, "finding", outs[:1], evidence=f"(absent) clearConsentData() — {clean(outs[0][2])}")
    return run


GCM_KEYS = ("analytics_storage", "ad_storage", "ad_user_data", "ad_personalization_signals")


def c_gcm(cid, plat):
    def run(c: Ctx):
        if "brands" not in c.flows:
            c.emit(cid, "na", reason="flow-tcf")
            return
        sdk = (r"firebase-analytics|com\.google\.firebase\.analytics" if plat == "android"
               else r"firebase-ios-sdk|import FirebaseAnalytics")
        if not c.repo.has(sdk):
            c.emit(cid, "na", reason="no-google-sdk")
            return
        # setConsent must sit in the callback: within the 15 lines that follow it.
        forwards = any(any("setConsent(" in l for l in c.repo.files[rel][n - 1:n + 15])
                       for rel, n, _ in c.repo.grep(r"onGoogleConsentModeUpdate", SOURCE))
        if plat == "android":
            tags = [t for rel in c.repo.files if rel.endswith(".xml")
                    for t in re.findall(r"<meta-data\b[^>]*>", c.repo.text(rel), re.S)]
            denied = {m.group(1) for t in tags if re.search(r"android:value\s*=\s*[\"']false[\"']", t)
                      for m in [re.search(r"android:name\s*=\s*[\"']google_analytics_default_allow_(\w+)[\"']", t)] if m}
            defaults = set(GCM_KEYS) <= denied
            anchor = (r"onGoogleConsentModeUpdate", r"AxeptioSDK\.initialize")
        else:
            plist = "\n".join(c.repo.text(r) for r in c.repo.files if r.endswith(".plist"))
            defaults = all(re.search(rf"GOOGLE_ANALYTICS_DEFAULT_ALLOW_{k.upper()}</key>\s*<false/>", plist) for k in GCM_KEYS)
            anchor = (r"onGoogleConsentModeUpdate", r"Axeptio\.shared\.initialize")
        if forwards and defaults:
            c.emit(cid, "pass")
        else:
            missing = ", ".join(w for w, ok in (("setConsent forwarding", forwards), ("denied defaults", defaults)) if not ok)
            c.absent(cid, missing, *anchor)
    return run


def c_tcf(cid):
    def run(c: Ctx):
        if "tcf" in c.flows:
            c.emit(cid, "manual")
        else:
            c.emit(cid, "na", reason="flow-brands")
    return run


def c_webshare(cid, token_rx):
    def run(c: Ctx):
        shares = c.repo.grep(r"axeptio_token", SOURCE)
        if shares and all(BEARER.search(h[2]) for h in shares):
            c.emit(cid, "na", reason="covered-by-WV-01")
        elif shares:
            bad = [h for h in shares if not BEARER.search(h[2]) and not c.repo.has(token_rx, files={h[0]})]
            c.emit(cid, "finding" if bad else "pass", bad)
        elif c.repo.has(WEBVIEW, SOURCE):
            c.emit(cid, "manual")
        else:
            c.emit(cid, "na", reason="no-webview")
    return run


def c_and10(c: Ctx):
    hits = c.repo.grep(r"resourceConfigurations|localeFilters", BUILD)
    c.emit("AND-10", "manual" if hits else "pass", evidence=clean(hits[0][2]) if hits else "")


def c_and11(c: Ctx):
    files = {h[0] for h in c.repo.grep(r"AxeptioSDK\.initialize\(", SOURCE)}
    hits = c.repo.grep(r"(?i)permission", SOURCE, files)
    c.emit("AND-11", "manual" if hits else "na", reason=None if hits else "no-permissions")


def c_and12(c: Ctx):
    listeners = c.repo.grep(r"setEventListener\(", {".kt", ".java"})
    if not listeners:
        c.absent("AND-12", "setEventListener with onError", r"AxeptioSDK\.initialize")
    elif any(c.repo.has(r"\bonError\b", files={h[0]}) for h in listeners) or any(
            c.repo.has(r"\bonError\b", files={h[0]}) for h in c.repo.grep(r":\s*AxeptioEventListener\b", SOURCE)):
        c.emit("AND-12", "pass")
    else:
        c.emit("AND-12", "finding", listeners[:1], evidence=f"(absent) onError — {clean(listeners[0][2])}")


def c_ios02(c: Ctx):
    inits = c.repo.grep(r"Axeptio\.shared\.initialize\(", {".swift"})
    if not inits:
        c.absent("IOS-02", "Axeptio.shared.initialize", r"AxeptioSDK")
    elif len(inits) > 1:
        c.emit("IOS-02", "finding", inits)
    elif _called_from(c, inits[0], r"@main|didFinishLaunchingWithOptions|@UIApplicationMain", r"\bfunc\s+(\w+)"):
        c.emit("IOS-02", "pass")
    else:
        c.emit("IOS-02", "finding", inits)


LAUNCH_FUNCS = {"application", "didFinishLaunchingWithOptions", "onCreate"}


def _called_from(c: Ctx, hit, entry_rx, fn_rx) -> bool:
    """The call is in an entry-point file, or one hop away: its enclosing function is called from one."""
    rel, n, _ = hit
    entries = {h[0] for h in c.repo.grep(entry_rx, SOURCE)}
    names = [m.group(1) for l in c.repo.files[rel][:n] for m in [re.search(fn_rx, l)] if m]
    if rel in entries and (not names or names[-1] in LAUNCH_FUNCS):
        return True  # inside init() or a launch callback of the entry point
    return bool(names) and any(c.repo.has(rf"(?<!func )\b{names[-1]}\(", files={e}) for e in entries)


def c_ios03(c: Ctx):
    shows = c.repo.grep(r"makeConsentFlow|presentConsentFlow", {".swift"})
    if not shows:
        c.absent("IOS-03", "makeConsentFlow / presentConsentFlow", r"Axeptio\.shared\.initialize")
        return
    gated = [h for h in shows if _near(c, h[0], h[1], r"shouldDisplayConsents|\.ready\(", before=15, after=15)]
    c.emit("IOS-03", "pass" if gated else "finding", [] if gated else shows[:1])


def c_ios05(c: Ctx):
    plists = [r for r in c.repo.files if r.endswith("Info.plist")]
    plist_text = "\n".join(c.repo.text(r) for r in plists)
    settings = "\n".join(c.repo.text(r) for r in c.repo.files if r.endswith(".pbxproj"))
    need = ["NSUserTrackingUsageDescription"]
    inits = "\n".join("\n".join(c.repo.files[rel][n - 1:n + 8])
                      for rel, n, _ in c.repo.grep(r"Axeptio\.shared\.initialize\(", {".swift"}))
    if ".camera" in inits:
        need.append("NSCameraUsageDescription")
    if ".microphone" in inits:
        need.append("NSMicrophoneUsageDescription")
    missing = [k for k in need if f"<key>{k}</key>" not in plist_text and f"INFOPLIST_KEY_{k}" not in settings]
    if not missing:
        c.emit("IOS-05", "pass")
    elif plists:
        line = next((i for i, l in enumerate(c.repo.files[plists[0]], 1) if "<dict>" in l), 1)
        c.emit("IOS-05", "finding", [(plists[0], line, "")], evidence="(absent) " + ", ".join(missing))
    else:
        c.absent("IOS-05", ", ".join(missing), r"Axeptio\.shared\.initialize")


def run_webview(c: Ctx, token_rx):
    shares = c.repo.grep(r"axeptio_token", SOURCE)
    if not shares:
        reason = "no-axeptio-token" if c.repo.has(WEBVIEW, SOURCE) else "no-webview"
        for cid in ("WV-01", "WV-02", "WV-03", "WV-04", "WV-05", "WV-06"):
            c.emit(cid, "na", reason=reason)
        return
    wv01 = [h for h in shares if BEARER.search(h[2])]
    c.emit("WV-01", "finding" if wv01 else "pass", wv01)
    c.emit("WV-02", "manual")
    c.emit("WV-03", "manual")
    wv04 = [h for h in shares if re.search(r"[?&]axeptio_token=", h[2])]
    c.emit("WV-04", "finding" if wv04 else "pass", wv04)
    files = {h[0] for h in shares}
    wv05 = [h for h in c.repo.grep(LOG, SOURCE, files) if re.search(r"(?i)url|axeptio_token", h[2])]
    c.emit("WV-05", "finding" if wv05 else "pass", wv05)
    c.emit("WV-06", "manual")


CHECKS = {
    "VER-01": c_ver01, "VER-02": c_ver02, "VER-03": c_ver03, "VER-06": c_ver06,
    "AUTH-02": c_auth02, "AUTH-03": c_auth03, "AUTH-04": c_auth04,
    "FLOW-06": c_manual("FLOW-06"), "EVT-07": c_evt07, "STO-06": c_manual("STO-06"),
    **{f"A11Y-0{i}": c_manual(f"A11Y-0{i}") for i in range(1, 7)},
    "AND-01": c_token("AND-01", "android"), "AND-02": c_and02, "AND-03": c_and03,
    "AND-04": c_service("AND-04", r"targetService\s*=|configId\s*="),
    "AND-05": c_and05,
    "AND-06": c_clear("AND-06"), "AND-07": c_gcm("AND-07", "android"), "AND-08": c_tcf("AND-08"),
    "AND-09": c_webshare("AND-09", r"getAxeptioToken"), "AND-10": c_and10, "AND-11": c_and11, "AND-12": c_and12,
    "IOS-01": c_token("IOS-01", "ios"), "IOS-02": c_ios02, "IOS-03": c_ios03,
    "IOS-04": c_service("IOS-04", r"cookiesConfiguration:"), "IOS-05": c_ios05,
    "IOS-06": c_ios06,
    "IOS-07": c_clear("IOS-07"), "IOS-08": c_gcm("IOS-08", "ios"), "IOS-09": c_tcf("IOS-09"),
    "IOS-10": c_webshare("IOS-10", r"\baxeptioToken\b"), "IOS-11": c_manual("IOS-11"),
    "WV-01": None, "WV-02": None, "WV-03": None, "WV-04": None, "WV-05": None, "WV-06": None,
}


def scan(root, latest: dict) -> dict:
    repo = Repo(pathlib.Path(root))
    platforms, flows, evidence = detect(repo)
    versions = {"android": android_version(repo) if "android" in platforms else (None, None),
                "ios": ios_version(repo) if "ios" in platforms else (None, None)}
    ctx = Ctx(repo, platforms, flows, latest, versions, set())
    order = [c["id"] for c in CATALOGUE["checks"]]
    # Token checks first, so every literal they find is masked in later evidence.
    first = [i for i in order if i in ("AND-01", "IOS-01")]
    ran_webview = False
    for cid in first + [i for i in order if i not in first]:
        if not set(CHECK_DEFS[cid]["platforms"]) & set(platforms):
            continue
        if CHECKS[cid] is None:
            if not ran_webview:
                run_webview(ctx, None)
                ran_webview = True
            continue
        CHECKS[cid](ctx)
    rank = {cid: i for i, cid in enumerate(order)}
    results = sorted(ctx.out, key=lambda r: (rank[r["id"]], r["file"] or ""))
    for r in results:
        r["evidence"] = clean(r["evidence"], ctx.secrets) if r["evidence"] else r["evidence"]
    meta = {"platforms": platforms, "flows": flows, "evidence": evidence,
            "sdk_versions": {p: versions[p][0] for p in platforms if versions[p][0]},
            "latest": {p: latest[p] for p in platforms if latest.get(p)},
            "guide_ref": CATALOGUE["guide_ref"]}
    return {"meta": meta, "results": results}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("repo")
    ap.add_argument("--latest-android")
    ap.add_argument("--latest-ios")
    a = ap.parse_args(argv)
    latest = {k: v for k, v in (("android", a.latest_android), ("ios", a.latest_ios)) if v}
    try:
        out = scan(a.repo, latest)
    except NoSdkError as e:
        print(f"audit.py: {e}", file=sys.stderr)
        return 2
    print(json.dumps(out, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
