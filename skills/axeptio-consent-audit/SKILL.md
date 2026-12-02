---
name: axeptio-consent-audit
description: Audit an app's existing Axeptio consent integration (iOS or Android native SDK, or the headless CMP API from native, React Native, Flutter, Unity or WebView apps) against the official Axeptio integration guide. Covers authentication, headers, consent flow for Brands and IAB TCF, events, consent and cookie storage, accessibility and SDK/API versions. Writes a tracked Markdown report with stable finding IDs and severities; re-running it marks findings as fixed, open or reopened. Use when reviewing, checking or re-checking an Axeptio integration.
---

# Axeptio consent audit

**Goal:** a read-only audit of the user's code. It ends with an updated `axeptio-consent-audit.md`: every finding has a stable ID, a severity, a `file:line` and the guide section it breaks.

**Source of truth:** the [Axeptio headless CMP integration guide](https://github.com/axeptio/headless-cmp-client/tree/master/docs). It targets mobile API 0.28.0 (0.27.0 accepted) and SDK 1.4.1. `/mobile/*` is unversioned and changes in place: check `GET /mobile/changelog`.

**Rules:**

- Never edit the audited code. The only file you write is the report.
- Never print a secret. Mask tokens in evidence: first 4 characters, then `…`.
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

Record the evidence `file:line` for each detection. Several integrations in one repository: audit each and give them separate sections.

## 3. Check versions

Run `references/versions.md` first. Resolve the latest SDK and API versions live. If the skill is behind, write the stale-skill warning in the header.

## 4. Run the checks

Run `references/core.md`, keeping only the rows whose `Applies` and `Flow` columns match. Then run the overlay or overlays.

For each check, read the code named in `Look for`, follow the call sites, and record one outcome:

- **finding:** one row per occurrence, with `file:line` and up to 2 lines of masked evidence.
- **pass:** do not list it.
- **N/A:** give a one-word reason (`sdk-handles`, `flow-brands`, `flow-tcf`, `no-webview`, `no-events`).
- **manual:** add it to the checklist, with its guide link.

Severity comes from the catalogue. Do not change it, except where a row states a condition. Match the SDK version in use against `references/known-issues.md`.

## 5. Write the report

Use `references/report-template.md`:

- one section per category, as a table keyed by finding ID;
- a progress row appended for this run;
- the statuses NEW / OPEN / FIXED / REOPENED / ACCEPTED.

Escape `|` in table cells as `\|`.

## 6. Summarise in chat

Print:

- the report path;
- the per-severity counts of open findings;
- the IDs that are NEW, FIXED or REOPENED in this run;
- the top 3 blockers, each with its guide link.

Offer the integrate skill (`axeptio-consent-integrate`) to fix the findings.
