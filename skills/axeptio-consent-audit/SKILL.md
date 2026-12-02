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

If `axeptio-consent-audit.md` exists (or the path the user gave), read it and follow the re-run rules in `references/report-template.md`.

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

## 3. Check versions

Run `references/versions.md` first. Resolve the latest SDK and API versions live. If the skill is behind, write the stale-skill warning in the header.

## 4. Run the checks

Run `references/core.md`, keeping only the rows whose `Applies` and `Flow` columns match. Then run the overlay or overlays.

For each check, read the code named in `Look for`, follow the call sites, and record one outcome:

- **finding:** **one row per check per file**. `Location` lists every line, e.g. `App.js:175, 270, 308`. Evidence is the first occurrence (up to 2 lines, masked).
  - When a check finds something *missing* (no `429` handling, no timeout), anchor it at the most relevant call site and start the evidence with `(absent)`.
- **pass:** do not list it. Rows removed by the `Applies` / `Flow` filter are not listed either.
- **N/A:** a one-word reason. Use these where they fit, or coin one: `sdk-handles`, `no-sdk`, `flow-brands`, `flow-tcf`, `no-webview`, `no-events`, `no-vendor-sdk`, `no-google-sdk`, `no-sign-out`, `not-rn`.
- **manual:** a checklist item with its guide link. Use it for anything that needs runtime behaviour, visuals, or code outside the repository (a web page, a backend).

**Overlaps:** an overlay row marked `Refines <ID>` and its core check describe the same defect. If both fire on the same file, write one row per refined core ID that fired, each with the higher severity and both guide links. Do not add a separate overlay row.

**Severity:** it comes from the catalogue. Do not change it, except where a row states a condition. Rows with severity INFO go only under **Info** and are not counted.

**Known issues:** list a known issue when its `Applies when` matches the app. For the SDK tables, the app's SDK version must be in the affected range.

## 5. Write the report

Use `references/report-template.md`:

- one section per category, as a table keyed by finding ID;
- a progress row appended for this run;
- the statuses NEW / OPEN / FIXED / REOPENED / RETIRED / ACCEPTED.

Escape `|` in table cells as `\|`.

## 6. Summarise in chat

Print only:

- the report path;
- the per-severity counts of open findings;
- the IDs that are NEW, FIXED, REOPENED or RETIRED in this run;
- the 3 highest-severity open findings (ties: catalogue order), each with its guide link;
- on the first run, a reminder to commit the report.

Then offer the integrate skill (`axeptio-consent-integrate`) to fix them.
