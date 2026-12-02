# Report file: template and tracking rules

## Where

Always write `axeptio-consent-audit.md` at the root of the audited repository, unless the user names another path. Recommend committing it: git history then shows the progress between runs.

## Re-run algorithm

1. If the file exists, read it first. Load every finding row with its hidden fingerprint, status, `First seen` and any `ACCEPTED` reason, plus the ticked manual items.
2. Run all applicable checks. For each hit, compute the fingerprint `<CHECK-ID>|<file path>|<evidence>`. Normalise the evidence: trim it, collapse whitespace, and mask secrets. Never include the line number.
3. Match each hit to an old row by fingerprint. If none matches, match by `<CHECK-ID>|<file path>` where only one candidate exists.
4. Set the status of each row:

| Before         | Now found | New status                                  |
| -------------- | --------- | ------------------------------------------- |
| (none)         | yes       | `NEW` (new ID: `<CHECK-ID>-<next n>`)       |
| `NEW` / `OPEN` | yes       | `OPEN`                                      |
| `NEW` / `OPEN` | no        | `FIXED` (keep row, set `Last seen` = today) |
| `FIXED`        | yes       | `REOPENED`                                  |
| `REOPENED`     | yes / no  | `OPEN` / `FIXED`                            |
| `ACCEPTED`     | yes / no  | `ACCEPTED` (kept) / `FIXED`                 |

5. Never reuse or renumber an ID. Never delete a row. Update `Location` to the current `file:line`.
6. Append one row to **Progress**. Keep the ticks in **Manual verification**.
7. In chat, print only the summary: per-severity counts, plus the IDs that are NEW, FIXED and REOPENED in this run.

Only a human sets `ACCEPTED`, by editing the row's status and adding a reason. Keep it as written.

## Template

````markdown
# Axeptio consent audit

- Repository: `<name>` at `<commit>`
- Last run: <YYYY-MM-DD>
- Detected: <platform>, <native SDK x.y.z | headless API>, flow <Brands | TCF | both> (evidence: `<file:line>`)
- Tracks: core, <overlay>, <webview?>
- Guide: headless-cmp-client `<commit>` · API target 0.28.0 (0.27.0 accepted) · live prod <v>, staging <v>
- Latest SDK: iOS <v>, Android <v>
- <Skill may be stale: …, if applicable>

Check `GET /mobile/changelog` for changes after this run.

## Progress

| Run date   | Commit  | BLOCKER | HIGH | MEDIUM | LOW | Fixed | New | Reopened |
| ---------- | ------- | ------- | ---- | ------ | --- | ----- | --- | -------- |
| 2026-12-02 | abc1234 | 1       | 4    | 6      | 2   | 0     | 13  | 0        |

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

Put each row's fingerprint as an HTML comment at the end of its `Finding ID` cell, for example `AUTH-01-1 <!-- fp: AUTH-01|App.js|const apiToken = `project_…` -->`. Omit empty category sections. Put a category without findings in one line: `No findings.`
