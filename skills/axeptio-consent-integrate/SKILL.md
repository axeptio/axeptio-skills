---
name: axeptio-consent-integrate
description: Integrate Axeptio consent into an app, step by step, following the official Axeptio integration guide. Supports the iOS and Android native SDKs and the headless CMP API (native iOS/Android with own UI, React Native/Expo, Flutter, Unity), Brands and IAB TCF flows, and sharing consent with WebViews or Custom Tabs. Use when adding Axeptio consent, a cookie/consent banner backed by Axeptio, or migrating to the Axeptio SDK or headless API.
---

# Axeptio consent integration

**Goal:** a working Axeptio consent integration in the user's codebase. It is verified on staging, then checked with the audit skill.

**Source of truth:** the [Axeptio headless CMP integration guide](https://github.com/axeptio/headless-cmp-client/tree/master/docs). Read each linked section before you write code, and follow it. Do not invent API shapes. This skill targets mobile API 0.28.0 (0.27.0 accepted) and SDK 1.4.1. `/mobile/*` changes in place: run `curl -s https://headless-api.axeptio.tech/mobile/changelog` and read the entries newer than 0.28.0 before you start.

**Rules:**

- **Never write a real token, project ID or configuration ID into code.** Use placeholders (`<PROJECT_ID>`, `<CONFIG_ID>`, `<BEARER_TOKEN>`), loaded from uncommitted configuration, secure storage or a backend. Ask the user how secrets reach the build.
- Never put the bearer token in a URL or a log.
- Build against staging (`https://staging-api.axeptio.tech`) first.
- Copy no more code than the guide shows. Adapt it to the app's existing patterns: HTTP client, state, storage, UI kit.
- Ask before adding a dependency.

## 1. Detect the stack and pick the path

Read the build files: `Package.swift` / `*.xcodeproj`, `build.gradle(.kts)`, `package.json`, `pubspec.yaml`, `ProjectSettings`. Confirm with the user:

| Platform                | Native SDK (Axeptio screens) | Headless API (app's own screens) |
| ----------------------- | ---------------------------- | -------------------------------- |
| iOS                     | `ios-sdk`                    | `headless-native`                |
| Android                 | `android-sdk`                | `headless-native`                |
| React Native / Expo     | not available                | `react-native`                   |
| Flutter, Unity, other   | not available                | `headless-other`                 |
| Opens Axeptio web pages | add `webview`                | add `webview`                    |

**Flow:** Brands (Axeptio vendor flow) or TCF (IAB TCF v2). It comes from the project's configuration `flowType`. Ask the user, or read it from `GET /mobile/configurations/{projectId}`.

## 2. Prerequisites

Confirm the project, bearer token and configuration exist: [onboarding](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/onboarding.md) and [credentials](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/credentials.md). Have the user run `GET /mobile/auth/me` on staging. Never ask them to paste the token into the chat.

## 3. Resolve the SDK version (SDK paths)

Use the latest stable release, never a pre-release: `gh release list -R axeptio/native-ios-sdk --exclude-pre-releases -L 1` (or `native-android-sdk`). Pin it, and state the version in your summary. Check that the toolchain meets the guide's minimums before you install.

## 4. Follow the path

Open `references/platforms.md`, go to the section for the path, and run its steps in order. Each step links to the guide section that holds the detail.

## 5. Verify

1. Build and run the app against staging.
2. Run the guide's [verify on staging](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/consent-workflow.md#verify-on-staging) sequence (headless), or the SDK's show / accept / reject / reopen cycle (SDK).
3. For `webview`, run the guide's [verifying it works](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/webview-consent-sharing.md#verifying-it-works) on production, with a test install.
4. Run the `axeptio-consent-audit` skill. Fix every BLOCKER and HIGH finding, then re-run it until they show `FIXED`.

## 6. Summarise

Give the user:

- the path and flow chosen;
- the SDK or API version targeted;
- the files changed;
- where each placeholder must be filled in;
- what is left to verify by hand (accessibility, go-live on production per [onboarding](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/onboarding.md#5-go-live)).
