# Report file: template and tracking rules

## Where

Always write `axeptio-consent-audit.md` at the root of the audited repository, unless the user names another path. Recommend committing it: git history then shows the progress between runs.

## Re-run algorithm

`scripts/report.py` implements this algorithm; `tests/test_report.py` covers each transition.

1. If the file exists, read it first. Load every finding row with its fingerprint, status, `First seen` and any `ACCEPTED` reason, plus the ticked manual items.
2. Run all applicable checks. A finding is **one row per check per file** (SKILL.md §5). Its fingerprint is `<CHECK-ID>:<file path>` (a `:`, so the table cell holds no pipe), with no line number and no evidence, so edits and moved lines keep the ID.
3. Match each hit to an old row by fingerprint. A finding that moves to another file counts as FIXED in the old file and NEW in the new one.
4. Set the status of each row:

| Before         | Now found          | New status                                               |
| -------------- | ------------------ | -------------------------------------------------------- |
| (none)         | yes                | `NEW` (new ID: `<CHECK-ID>-<next n>`)                    |
| `NEW` / `OPEN` | yes                | `OPEN`                                                   |
| `NEW` / `OPEN` | no, code changed   | `FIXED` (keep row and last-known Location)               |
| `NEW` / `OPEN` | no, code unchanged | `RETIRED` (the check or its scope changed, not the code) |
| `FIXED`        | yes                | `REOPENED`                                               |
| `REOPENED`     | yes / no           | `OPEN` / `FIXED`                                         |
| `ACCEPTED`     | yes / no           | `ACCEPTED` (status cell kept) / `FIXED`                  |

5. Never reuse or renumber an ID. Never delete a row. For every row still found, `ACCEPTED` included, refresh `Location` and `Evidence`, and set `Last seen` to today. A `FIXED` or `RETIRED` row keeps its last-known values. Also refresh every other line reference in the report: header evidence, known issues and evidence text.
   - `FIXED` vs `RETIRED`: each row stores its check's definition hash (`def:` in the fingerprint comment). A row is `RETIRED` when its check no longer runs, is now N/A, or has a different hash; otherwise `FIXED`.
6. Append one row to **Progress**. It counts open findings: `NEW`, `OPEN` and `REOPENED`; `ACCEPTED`, `FIXED`, `RETIRED` and INFO are not counted. The `Fixed` column counts only `FIXED`.
   - **Manual verification:** add the new items, keep the ticked ones, and remove an unticked item only when its check no longer applies.
   - Rebuild **Not applicable**, **Guide gaps**, **Known issues** and **Info** on every run.
7. In chat, print the summary of SKILL.md §7.

Only a human sets `ACCEPTED`, by editing the row's status and adding a reason. Keep it as written.

## Template

````markdown
# Axeptio consent audit

- Repository: `<name>` at `<commit>`
- Last run: <YYYY-MM-DD>
- Detected: <platform>, <native SDK x.y.z | headless API> (evidence: `<file:line>`)
- Detected: flow <Brands | TCF | both> (evidence: `<file:line>`)
- Detected: <add-on, e.g. WebView sharing> (evidence: `<file:line>`)
- Tracks: core, <overlay>, <webview?>
- Guide: headless-cmp-client `<commit>` · API target 0.28.0 (0.27.0 accepted) · live prod <v>, staging <v>
- Latest SDK: iOS <v>, Android <v>
- <Skill may be stale: …, if applicable>

Check `GET /mobile/changelog` for changes after this run.

## Progress

| Run date   | Commit  | BLOCKER | HIGH | MEDIUM | LOW | Fixed | New | Reopened | Retired |
| ---------- | ------- | ------- | ---- | ------ | --- | ----- | --- | -------- | ------- |
| 2026-12-02 | abc1234 | 1       | 4    | 6      | 2   | 0     | 13  | 0        | 0       |

## Versions

| Finding ID | Check | Sev | Status | Location | Evidence | Expected | Guide | First seen | Last seen |
| ---------- | ----- | --- | ------ | -------- | -------- | -------- | ----- | ---------- | --------- |

## Authentication

<same columns>

## Headers

## Consent flow — common

## Consent flow — Brands

## Consent flow — TCF

## Events

## Consent and cookie storage

## Accessibility

## Platform: <overlay name>

## WebView

## Manual verification

- [ ] A11Y component 1 — consent banner: screen reader, focus, 200% text ([guide](…))

## Not applicable

| Check | Reason |
| ----- | ------ |

## Guide gaps

## Known issues

| ID | Applies because | Status |
| -- | --------------- | ------ |

## Info
````

Put each row's fingerprint as an HTML comment at the end of its `Finding ID` cell, for example `AUTH-01-1 <!-- fp: AUTH-01:App.js def:1a2b3c4d -->`. For each category in the tracks that ran, write `No findings.` when it has none. Omit categories that are out of scope, for example TCF in a Brands app. For a missing behaviour, start the evidence with `(absent)` and anchor it at the most relevant call site.
