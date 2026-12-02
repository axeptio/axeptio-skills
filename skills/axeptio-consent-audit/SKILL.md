---
name: axeptio-consent-audit
description: Audit an app's existing Axeptio consent integration (iOS or Android native SDK, or the headless CMP API from native, React Native, Flutter, Unity or WebView apps) against the official Axeptio integration guide. Covers authentication, headers, consent flow for Brands and IAB TCF, events, consent and cookie storage, accessibility and SDK/API versions. Writes a tracked Markdown report with stable finding IDs and severities; re-running it marks findings as fixed, open or reopened. Use when reviewing, checking or re-checking an Axeptio integration.
---

# Axeptio consent audit

**Goal:** a read-only audit of the user's code. It ends with an updated `axeptio-consent-audit.md`: every finding has a stable ID, a severity, a `file:line` and the guide section it breaks.

**Source of truth:** the [Axeptio headless CMP integration guide](https://github.com/axeptio/headless-cmp-client/tree/master/docs). It targets mobile API 0.28.0 (0.27.0 accepted) and SDK 1.4.1. `/mobile/*` is unversioned and changes in place: check `GET /mobile/changelog`.

**Rules:**

- Never edit the audited code. The only file you write is the report.
- Never print a secret. Mask tokens in evidence: keep the first 4 characters, then `…`. For a token built from a template (`` `project_${id}_token` ``), mask the whole literal part.
- A check that needs runtime or visual review goes under **Manual verification**. It is never marked as passed.
- Defects on Axeptio's side are not user findings. Report them from `references/known-issues.md`.

## 1. Load the previous report

If `axeptio-consent-audit.md` exists (or the path the user gave), keep it: `report.py` reads it and applies the re-run rules of `references/report-template.md`.

## 2. Detect what to audit

| Signal in code                                                  | Integration              | Overlay                                  |
| --------------------------------------------------------------- | ------------------------ | ---------------------------------------- |
| `import AxeptioSDK`                                             | iOS native SDK           | `references/platform-ios-sdk.md`         |
| `io.axeptio.sdk`                                                | Android native SDK       | `references/platform-android-sdk.md`     |
| Swift / Kotlin calling `/mobile/`                               | Headless, native UI      | `references/platform-headless-native.md` |
| `react-native` / `expo` in `package.json` calling `/mobile/`    | Headless, React Native   | `references/platform-react-native.md`    |
| Flutter, Unity or another stack calling `/mobile/`              | Headless, other          | `references/platform-headless-other.md`  |
| `axeptio_token`, WebView, Custom Tabs, `SFSafariViewController` | WebView sharing (add-on) | `references/platform-webview.md`         |

**Flow:**

- TCF if you see `flowType: "tcf"`, `AxeptioService.Publisher`, `.flowType(.tcf)`, `tcString` or `/mobile/tcf/`.
- Brands if you see `.brands`, `AxeptioService.Brands`, or `preferences.vendors` with no TC string.
- If both appear, run both.
- If neither appears, ask the user.

"Calling the API" also means a base URL holding the host or `/mobile`, with relative paths such as `${apiBase}/consents/...`. Record one evidence `file:line` per detection; the header has one line per detection. Several integrations in one repository: audit each and give them separate sections.

## 3. Native SDK apps: run the scripts

For an iOS or Android SDK app, every SDK-track check (versions, authentication, events, storage, accessibility, the platform overlay and WebView) runs in `scripts/audit.py`. Do not apply those checks yourself, and do not change an outcome the script gives.

Python 3.12 or later is required (stock macOS ships 3.9: use a Homebrew or pyenv Python). Resolve the scripts directory: `$CLAUDE_PLUGIN_ROOT/skills/axeptio-consent-audit/scripts` when that variable is set, otherwise the `scripts/` folder next to this file. Stop if neither exists.

```bash
S="${CLAUDE_PLUGIN_ROOT:+$CLAUDE_PLUGIN_ROOT/skills/axeptio-consent-audit/scripts}"
S="${S:-<directory of this SKILL.md>/scripts}"
A=$(gh release list -R axeptio/native-android-sdk --exclude-pre-releases -L 1 --json tagName -q '.[0].tagName')
I=$(gh release list -R axeptio/native-ios-sdk --exclude-pre-releases -L 1 --json tagName -q '.[0].tagName')
R=$(mktemp)
python3 "$S/audit.py" <repo> --latest-android "$A" --latest-ios "$I" > "$R"
```

- Without `gh`, read `tag_name` from `https://api.github.com/repos/axeptio/native-<ios|android>-sdk/releases/latest`. Offline, omit the flags: VER-01 becomes a manual item.
- Exit code 2 means no native SDK: go to §4.
- Each result has an `outcome`: `finding`, `pass`, `na` (with `reason`), `manual` or `info`. Evidence is already masked.
- `VER-06` is `info`: add the matching entries of `references/known-issues.md` (SDK version in the affected range) to `notes.json` as `known_issues`.
- Also check the API changelog and the guide head (`references/versions.md` § Skill freshness) and put any stale-skill warning in `notes.json` as a `header` line.

## 4. Headless apps: apply the catalogue

For a headless integration (native UI, React Native, Flutter, Unity, other), apply `references/versions.md` (VER-04, VER-05), `references/core.md` and the overlay. These tracks are not scripted yet. Record each outcome as a JSON result with the same fields the script emits (`id`, `outcome`, `file`, `lines`, `evidence`, `reason`, `severity`, `check`, `expected`, `guide`, `category`), without `def` (`report.py` hashes the rule's wording), and append them to the `results` list of the results file. With no native SDK, write `{"meta": {}, "results": [...]}` yourself and put the detection, tracks and API versions in `notes.json` `header` lines.

Keep only the rows whose `Applies` and `Flow` columns match. For each check, read the code named in `Look for` and follow the call sites:

- **finding:** **one result per check per file**, with every line in `lines`. Evidence is the first occurrence (up to 2 lines, masked). For a missing behaviour, anchor it at the most relevant call site and start the evidence with `(absent)`.
- **na:** a one-word reason: `sdk-handles`, `no-sdk`, `flow-brands`, `flow-tcf`, `no-webview`, `no-events`, `no-vendor-sdk`, `no-google-sdk`, `no-sign-out`, `not-rn`, or a new one.
- **manual:** anything that needs runtime behaviour, visuals, or code outside the repository.
- **Overlaps:** an overlay row marked `Refines <ID>` and its core check describe the same defect. If both fire on the same file, emit one result per refined core ID, with the higher severity and both guide links.
- **Severity** comes from the catalogue, except where a row states a condition. INFO rows go to **Info** and are not counted.

## 5. Write the report

Always write the report with the script, never by hand. It owns IDs, statuses and the Progress table (`references/report-template.md`).

```bash
python3 "$S/report.py" --results "$R" --out <repo>/axeptio-consent-audit.md \
  --date "$(date +%F)" --commit "$(git -C <repo> rev-parse --short HEAD)" --repo <name> [--notes notes.json]
```

`notes.json` holds `header` lines, `guide_gaps` (from `references/known-issues.md`) and `known_issues` (`id`, `applies`, `status`). A human sets `ACCEPTED: <reason>` in a row's status cell; the script keeps it.

## 6. Summarise in chat

Print only, from the JSON summary `report.py` prints:

- the report path;
- the per-severity counts of open findings;
- the IDs that are NEW, FIXED, REOPENED or RETIRED in this run;
- the 3 highest-severity open findings (ties: catalogue order), each with its guide link;
- on the first run, a reminder to commit the report.

Then offer the integrate skill (`axeptio-consent-integrate`) to fix them.
