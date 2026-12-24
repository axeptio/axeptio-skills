# Changelog

All notable changes to this project will be documented in this file.

## [1.6.0] - 2026-12-17

### Added

- **audit:** AND-05 checks the retry policy after `ConfigFetchFailed` on Android
- **audit:** AUTH-04 skips Android debuggable build type source sets and iOS build conditions that never ship

### Changed

- **skills:** target native SDK 1.5.0 and guide `v0.2.0`, pinned by release tag; HDR-11 is retired
- **integrate:** link the Android staging and token setup section of the guide
- **docs:** security policy and code owners

### Fixed

- **audit:** AND-02 follows calls from `Application.onCreate`, in Kotlin and Java, and ignores comments and strings
- **audit:** AUTH-04 ignores test source sets and iOS test targets, and keeps its finding when a build file cannot be read
- **audit:** AND-05 counts a network callback only when it reads validation before resuming the retry

## [1.5.0] - 2026-12-04

### Added

- **audit:** consent audit skill that checks an app's Axeptio native SDK integration against a check catalogue [MSK-395]
- **audit:** native SDK checks run from a tested script, with SDK fixtures and expected outcomes [MSK-395]
- **integrate:** consent integration skill for Android and iOS apps, with a dry-run mode [MSK-394]
- **plugin:** Claude Code plugin manifest and install and usage docs
- **ci:** tests, coverage and guide-link checks; fails when the native guide sections drift from the rules snapshot

### Changed

- **skills:** pinned to integration guide 62ed809 with the TCF consent-proof rules, the info-only Save exception and the resolved Brands rules
- **integrate:** web widget defaults for info-step vendors and Consent Mode, essential vendors, labels and Expo storage

### Fixed

- **audit:** false passes closed over three review rounds; a bearer token in a query string is flagged once (AUTH-02)
- **audit:** scans tracked files only, reads older reports, adds the RETIRED status and tighter re-run rules
- **skills:** page expiry marked web-only, Google Consent Mode submit step fixed

