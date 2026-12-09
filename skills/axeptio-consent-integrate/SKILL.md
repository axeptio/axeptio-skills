---
name: axeptio-consent-integrate
description: Integrate Axeptio consent into an app, step by step, following the official Axeptio integration guide. Supports the iOS and Android native SDKs and the headless CMP API (native iOS/Android with own UI, React Native/Expo, Flutter, Unity), Brands and IAB TCF flows, and sharing consent with WebViews or Custom Tabs. Use when adding Axeptio consent, a cookie/consent banner backed by Axeptio, or migrating to the Axeptio SDK or headless API.
---

# Axeptio consent integration

**Goal:** a working Axeptio consent integration in the user's codebase. It is verified on staging, then checked with the audit skill.

**Source of truth:** the [Axeptio headless CMP integration guide](https://github.com/axeptio/headless-cmp-client/tree/master/docs). Read each linked section before you write code, and follow it. Do not invent API shapes. This skill targets mobile API 0.28.0, SDK 1.5.0 and guide commit `551ab17`. `/mobile/*` changes in place: before you start, fetch the changelog from both hosts (`https://staging-api.axeptio.tech/mobile/changelog` and `https://headless-api.axeptio.tech/mobile/changelog`). Build for what staging serves, and stay compatible with what production serves.

**Rules:**

- **Never write a real token, project ID or configuration ID into code.** Use placeholders (`<PROJECT_ID>`, `<CONFIG_ID>`, `<BEARER_TOKEN>`), loaded from uncommitted configuration, secure storage or a backend. Ask the user which secret model they use. **Relay** (preferred): the app's backend calls the API and adds the bearer, so the bearer never reaches the device. **Vending**: the backend hands the bearer to the app, which keeps it in Keychain/Keystore and refetches it on `401`. Never bundle the bearer in a headless app. A native SDK takes the bearer at `initialize`, so on SDK paths load it from uncommitted build configuration or from your server, as the guide says; tell the user that a build-configuration token ships inside the app.
- Never put the bearer token in a URL or a log.
- Use staging (`https://staging-api.axeptio.tech`) in debug builds only. Release builds use production. The audit flags staging reachable in release.
- Copy no more code than the guide shows. Adapt it to the app's existing patterns: HTTP client, state, storage, UI kit.
- Ask before adding a dependency.
- **Dry run:** when the user asks for a dry run (`--dry-run`, "dry run", "just show the plan"), do steps 1–3 and read the step 4 references to build the plan, then print it and stop. Make no edit, install nothing and run no build. Questions you would ask become pre-apply items. Print the plan as a table: file (or `—`), change, guide section (or `—`). Then list the dependencies you would add (with versions, asked again at apply time), the values the user must supply, your assumptions, the pre-apply items and the guide gaps you hit. A later request without the dry run applies the same plan.

## 1. Detect the stack and pick the path

Read the build files: `Package.swift` / `*.xcodeproj`, `build.gradle(.kts)`, `package.json`, `pubspec.yaml`, `ProjectSettings`. Confirm with the user:

| Platform                | Native SDK (Axeptio screens) | Headless API (app's own screens) |
| ----------------------- | ---------------------------- | -------------------------------- |
| iOS                     | `ios-sdk`                    | `headless-native`                |
| Android                 | `android-sdk`                | `headless-native`                |
| React Native / Expo     | not available                | `react-native`                   |
| Flutter, Unity, other   | not available                | `headless-other`                 |
| Opens Axeptio web pages | add `webview`                | add `webview`                    |

**Flow:** Brands (Axeptio vendor flow) or TCF (IAB TCF v2). It comes from the project's configuration `flowType`. Ask the user. They can read it from `GET /mobile/configurations/{projectId}`; you never hold the bearer.

## 2. Prerequisites

Confirm the project, bearer token and configuration exist: [onboarding](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/onboarding.md) and [credentials](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/credentials.md). Have the user run `GET /mobile/auth/me` on staging. Never ask them to paste the token into the chat.

## 3. Resolve the SDK version (SDK paths)

Use the latest stable release, never a pre-release. Check native modules against the app's framework version, and use a dev build for Expo apps: `gh release list -R axeptio/native-ios-sdk --exclude-pre-releases -L 1` (or `native-android-sdk`). Pin it, and state the version in your summary. Check that the toolchain meets the guide's minimums before you install.

## 4. Follow the path

Open `references/platforms.md`, go to the section for the path, and run its steps in order. Each step links to the guide section that holds the detail.

## 5. Verify

1. Build and run a debug build against staging.
2. Run the guide's [verify on staging](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/consent-workflow.md#verify-on-staging) sequence (headless), or the SDK's show / accept / reject / reopen cycle (SDK).
3. For `webview`, run [verifying it works](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/webview-consent-sharing.md#verifying-it-works) on a **production** test install. The web widget only reads production consents.
4. Run the `axeptio-consent-audit` skill. Its first run creates `axeptio-consent-audit.md`; commit that file. Fix every BLOCKER and HIGH finding, and re-run the audit until they show `FIXED`.

## 6. Summarise

Give the user:

- the path and flow chosen;
- the SDK or API version targeted;
- the files changed;
- where each placeholder must be filled in;
- every **guide gap** you hit, with the choice you made (the user can confirm it with Axeptio);
- what is left to verify by hand (accessibility, go-live on production per [onboarding](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/onboarding.md#5-go-live)).
