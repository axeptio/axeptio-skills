---
name: axeptio-consent-audit
description: Audit an app's existing Axeptio consent integration (iOS or Android native SDK, or the headless CMP API from native, React Native, Flutter, Unity or WebView apps) against the official Axeptio integration guide. Covers authentication, headers, consent flow for Brands and IAB TCF, events, consent and cookie storage, accessibility and SDK/API versions. Writes a tracked Markdown report with stable finding IDs and severities; re-running it marks findings as fixed, open or reopened. Use when reviewing, checking or re-checking an Axeptio integration.
---

# Axeptio consent audit

**Goal:** a read-only audit of the user's code. It ends with an updated `axeptio-consent-audit.md`: every finding has a stable ID, a severity, a `file:line` and the guide section it breaks.

**Source of truth:** the [Axeptio headless CMP integration guide](https://github.com/axeptio/headless-cmp-client/tree/master/docs). It targets mobile API 0.28.0, SDK 1.5.0 and guide commit `117ad2d`. `/mobile/*` is unversioned and changes in place: check `GET /mobile/changelog`.

**Rules:**

- Never edit the audited code. The only file you write in the audited repository is the report; temporary files go in `mktemp` paths.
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

"Calling the API" also means a base URL holding the host or `/mobile`, with relative paths such as `${apiBase}/consents/...`. Record one evidence `file:line` per detection. Several integrations in one repository: audit each and give them separate sections.

## 3. Gather inputs (all apps)

Write two temporary files with `mktemp`, never inside the audited repository:

- **results file:** `{"meta": {...}, "results": [...]}`. For an SDK app, `audit.py` writes it (§4). For a headless app, you write it (§5), with `"meta": {}`.
- **notes file:** `{"header": [...], "guide_gaps": [...], "known_issues": [...]}`.
  - `header`: lines `report.py` does not write. Always `Tracks: <core, overlay, webview>` and `API: production <v>, staging <v>` (highest `version` of each host's `/mobile/changelog`). For a headless app, also one `Detected: <integration> (evidence: \`file:line\`)` line per detection and `Guide: headless-cmp-client <commit>`. Add the stale-skill warning of `references/versions.md` § Skill freshness when it applies.
  - `guide_gaps`: only the gaps of `references/known-issues.md` whose topic the app's code touches, as `GG-xx: <text>`.
  - `known_issues`: entries of `references/known-issues.md` whose `Applies when` matches, as `{"id", "applies", "status"}`. For the SDK tables, use the SDK version in use; when it is a range (`1.+`), use the version it resolves to today and say so in `applies`.

Python 3.12 or later is required (stock macOS ships 3.9: use a Homebrew or pyenv Python). The scripts sit in `$CLAUDE_PLUGIN_ROOT/skills/axeptio-consent-audit/scripts` when that variable is set, otherwise in the `scripts/` folder next to this file; stop if neither exists. Shell variables do not survive between tool calls: use absolute paths, or run §4 and §6 in one call.

## 4. Native SDK apps: run the script

If §2 found `AxeptioSDK` or `io.axeptio.sdk`, the app is an SDK app: run only the scripted SDK tracks, even if the code also calls `/mobile/` (EVT-07 covers that). Do not apply those checks yourself, and do not change an outcome the script gives.

```bash
S=<absolute scripts directory>; REPO=<absolute repo path>; R=<results file>
A=$(gh release list -R axeptio/native-android-sdk --exclude-pre-releases -L 1 --json tagName -q '.[0].tagName')
I=$(gh release list -R axeptio/native-ios-sdk --exclude-pre-releases -L 1 --json tagName -q '.[0].tagName')
python3 "$S/audit.py" "$REPO" --latest-android "$A" --latest-ios "$I" > "$R"
```

- Without `gh`, read `tag_name` from `https://api.github.com/repos/axeptio/native-<ios|android>-sdk/releases/latest`. Offline, omit the flags: VER-01 becomes a manual item.
- Exit code 2 (message on stderr, nothing in the results file) means no native SDK: go to §5.
- Each result has an `outcome`: `finding`, `pass`, `na` (with `reason`), `manual` or `info`. Evidence is already masked. The script reports overlay IDs (`AND-01`, `IOS-07`…) for the core checks they refine.

## 5. Headless apps: apply the catalogue

For a headless integration (native UI, React Native, Flutter, Unity, other), apply `references/versions.md` (VER-04, VER-05), `references/core.md` and the overlay. These tracks are not scripted yet. Write each outcome to the results file as a JSON result with the fields the script emits: `id`, `outcome`, `file`, `lines`, `evidence`, `reason`, `severity`, `check` (the catalogue's `Look for` text), `expected`, `guide`, `category` (the report section, e.g. `Authentication`, `Consent flow — Brands`, `Platform: React Native`). Leave out `def`: `report.py` derives it from `check` and `expected`.

Drop the rows whose `Applies` or `Flow` column does not match the app: they get no result. For each remaining check, read the code named in `Look for` and follow the call sites:

- **finding:** **one result per check per file**, with every line in `lines`. Evidence is the first occurrence (up to 2 lines, masked). For a missing behaviour, anchor it at the most relevant call site and start the evidence with `(absent)`.
- **na:** the check matches the app's track but does not apply, with a one-word reason: `sdk-handles`, `no-webview`, `no-events`, `no-vendor-sdk`, `no-google-sdk`, `no-sign-out`, `not-rn`, or a new one.
- **manual:** anything that needs runtime behaviour, visuals, or code outside the repository. Use the check's ID; for A11Y components, the A11Y ID with the component in `evidence`.
- **Overlaps:** an overlay row marked `Refines <ID>` and its core check describe the same defect. Emit no result for the overlay row. When it fires, emit the refined core ID instead, with the higher severity and both guide links.
- **Severity** comes from the catalogue, except where a row states a condition. INFO results go to **Info** and are not counted. A check can have two results (for example `na` and an `info` note).

## 6. Write the report

Always write the report with the script, never by hand. It owns IDs, statuses and the Progress table (`references/report-template.md`), and it reads reports written by earlier versions of this skill.

```bash
S=<absolute scripts directory>; REPO=<absolute repo path>
python3 "$S/report.py" --results <results file> --notes <notes file> --out "$REPO/axeptio-consent-audit.md" \
  --date "$(date +%F)" --commit "$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo none)" \
  --repo "$(basename "$REPO")"
```

A human sets `ACCEPTED: <reason>` in a row's status cell, and ticks manual items; the script keeps both.

## 7. Summarise in chat

Print only, from the JSON summary `report.py` prints:

- the report path;
- the per-severity counts of open findings;
- the IDs that are NEW, FIXED, REOPENED or RETIRED in this run;
- the 3 highest-severity open findings (ties: catalogue order), each with its guide link;
- on the first run, a reminder to commit the report.

Then offer the integrate skill (`axeptio-consent-integrate`) to fix them.
