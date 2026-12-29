# Integration paths

Each step names what to build and links to the guide section that holds the detail. Do the steps in order.

## ios-sdk — iOS with the Axeptio Swift SDK

1. Requirements: iOS 17+, Xcode 16+, Swift 5.9+ — [native-ios#requirements](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-ios.md#requirements).
2. Add the Swift package at the resolved version. Add `NSUserTrackingUsageDescription` (plus camera/microphone keys if you pass those permissions) — [native-ios#install](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-ios.md#install).
3. Initialise once, early. Load `authToken` from build config. Set `environment: .staging` for debug. Set `cookiesConfiguration` to `.flowType(.brands)`, `.flowType(.tcf)` or `.configId` — [native-ios#initialise](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-ios.md#initialise).
4. Show the flow when `shouldDisplayConsents` / `consentStatus` asks for it — [native-ios#show-consent](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-ios.md#show-consent).
5. Read consent, `onConsentsUpdated`, `clearConsentData()` on sign-out — [native-ios#read-and-share-consent](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-ios.md#read-and-share-consent).
6. Brands with Google Consent Mode: set the Firebase defaults to denied, then forward the updates — [native-ios#google-consent-mode-v2](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-ios.md#google-consent-mode-v2). TCF: vendors read the `IABTCF_*` keys.
7. Gate every vendor SDK on consent, and stop it when switched off — [screens#manage-consent](https://github.com/axeptio/headless-cmp-client/blob/master/docs/ui/screens.md#manage-consent).
8. Add a "Manage consent" entry. Open it with `.cookieOnly` (SDK 1.5.0 or later), and add `@unknown default` to any `switch` over `RootEntryPointType` — [native-ios#show-consent](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-ios.md#show-consent). Screens the app adds must meet [accessibility](https://github.com/axeptio/headless-cmp-client/blob/master/docs/ui/accessibility.md).
9. Events are sent by the SDK; check the ATT behaviour — [native-ios#att-and-analytics](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-ios.md#att-and-analytics).

## android-sdk — Android with the Axeptio Kotlin SDK

1. Requirements: `minSdk 26`, `compileSdk 36`+, JDK 21, Kotlin 2.2+ — [native-android#requirements](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-android.md#requirements).
2. Add the Maven repository and the dependency at the resolved version. Declare any runtime permissions — [native-android#install](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-android.md#install).
3. Initialise in `Application.onCreate()` and register the class in the manifest. `targetService` is `Brands` or `Publisher` (TCF) — [native-android#initialise](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-android.md#initialise). `token` comes from `BuildConfig` fed by `local.properties`, one token per build type — [native-android#keep-the-token-in-localproperties](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-android.md#keep-the-token-in-localproperties). Use `AxeptioEnvironment.Staging` in debug builds only — [native-android#use-staging-in-debug-builds-only](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-android.md#use-staging-in-debug-builds-only).
4. Collect `consentStatusFlow` and call `showConsentFlow` — [native-android#show-consent](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-android.md#show-consent).
5. Query methods, plus `clearConsentData()` on sign-out — [native-android#read-and-share-consent](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-android.md#read-and-share-consent).
6. Event listener with `onError`; Google Consent Mode → Firebase with manifest defaults denied — [native-android#events](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-android.md#events), [native-android#google-consent-mode-v2](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-android.md#google-consent-mode-v2).
7. Gate vendor SDKs on consent; add a "Manage consent" entry; meet [accessibility](https://github.com/axeptio/headless-cmp-client/blob/master/docs/ui/accessibility.md) on added screens.

## headless-native — iOS or Android with the app's own screens

1. HTTP client and JSON; bearer kept on a server or in Keychain / Keystore — [headless-native-app#requirements](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/headless-native-app.md#requirements), [authentication#secure-storage-recommendations](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/authentication.md#secure-storage-recommendations).
2. Launch sequence: stored token (else `GET /mobile/token` once), configurations, vendors, consent read; cache the config and the vendor list — [headless-native-app#initialise](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/headless-native-app.md#initialise). Multi-region: [geolocation](https://github.com/axeptio/headless-cmp-client/blob/master/docs/api-reference/geolocation.md).
3. Then follow **Common headless steps**.

## react-native — React Native / Expo

1. Read the example walk-through. Do not copy its demo-only parts: the in-state token and the lack of accessibility — [react-native#how-the-example-app-calls-the-api](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/react-native.md#how-the-example-app-calls-the-api).
2. Tokens in `react-native-keychain` or a backend — [react-native#store-tokens-securely](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/react-native.md#store-tokens-securely).
3. Expo: use `expo-secure-store`, or `react-native-keychain` with a dev build (not Expo Go). Pick a version whose peer range includes the app's React Native version: keychain 11 needs React Native 0.82 or later. Launch sequence as in [headless-other#initialise](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/headless-other.md#initialise).
4. Error handling and offline queue — [react-native#handle-errors-and-retries](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/react-native.md#handle-errors-and-retries), [react-native#queue-consent-submissions-offline](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/react-native.md#queue-consent-submissions-offline).
5. Then follow **Common headless steps**.

## headless-other — Flutter, Unity, other

1. Bearer calls go through the app's backend, or the token sits in secure storage — [headless-other#requirements](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/headless-other.md#requirements).
2. Stack notes: [headless-other#flutter](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/headless-other.md#flutter) or [headless-other#unity](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/headless-other.md#unity). Unity uses Newtonsoft JSON.
3. Launch sequence — [headless-other#initialise](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/headless-other.md#initialise).
4. Then follow **Common headless steps**.

## Common headless steps (Brands and TCF)

1. **Configuration:** pinned → `defaultConfigId`. Choose by device language or geolocation only when the project has several configurations and the user wants that; a shared web page needs the same `configId` — [consent-workflow#1-resolve-the-configuration](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/consent-workflow.md#1-resolve-the-configuration), [consent-workflow#languages](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/consent-workflow.md#languages).
2. **Read before UI:** `service` and `identifier` are required. No consent = `{"accept":false}` **with no `preferences`**, or `404`; a stored Reject all also has `accept: false` but carries `preferences` — [consent-workflow#2-read-the-stored-consent](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/consent-workflow.md#2-read-the-stored-consent).
3. **Screens:**
   - Brands: the per-config categories endpoint carries the welcome screen, the steps and the full vendor objects, so a separate vendors call is optional. See [screens](https://github.com/axeptio/headless-cmp-client/blob/master/docs/ui/screens.md) — welcome, purpose steps, read-only steps, vendor rows keyed on `name`, Accept / Reject / Save with equal weight.
   - TCF: [tcf#which-endpoint-when](https://github.com/axeptio/headless-cmp-client/blob/master/docs/api-reference/tcf.md#which-endpoint-when) — GVL status, projection, standard info, IAB texts.
   - Both: [accessibility](https://github.com/axeptio/headless-cmp-client/blob/master/docs/ui/accessibility.md) for every screen.
4. **Submit:**
   - Brands: body per [screens#buttons-and-what-they-send](https://github.com/axeptio/headless-cmp-client/blob/master/docs/ui/screens.md#buttons-and-what-they-send) and [consent-model](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/consent-model.md). Google Consent Mode: the four signals and `version: 2` inside `preferences`, only when the step is shown — see **Brands rules from the guide** below.
   - TCF: encode with a cached GVL version and your registered `cmpId`, then submit `tcString`, `cmpVersion` and `gdprApplies` — [tcf#encode-a-tc-string](https://github.com/axeptio/headless-cmp-client/blob/master/docs/api-reference/tcf.md#encode-a-tc-string), [tcf#submit-a-tcf-consent](https://github.com/axeptio/headless-cmp-client/blob/master/docs/api-reference/tcf.md#submit-a-tcf-consent). Add the consent proof (`preferences.vendors` keyed by `axeptio.name`, `preferences.config.name`, `accept` `true` only when every named vendor is `true`) — [tcf#consent-proof](https://github.com/axeptio/headless-cmp-client/blob/master/docs/api-reference/tcf.md#consent-proof). Map the choice per [tcf#from-the-users-choice-to-the-request](https://github.com/axeptio/headless-cmp-client/blob/master/docs/api-reference/tcf.md#from-the-users-choice-to-the-request): a partial choice sets only the switches turned on, and legitimate interest starts off. Encode a second string without ids `10000` and above for `IABTCF_TCString`. On mobile API 0.28.0 and later, send `vendorsDisclosed` with every vendor shown.
5. **Offline queue:** keep a pending choice until a `2xx` ([consent-workflow#4-submit-the-choice](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/consent-workflow.md#4-submit-the-choice)). Keep the item on a network error, `429` or `5xx`, and drop it only on any other `4xx`.
   **Errors:** `401`, `429` with `Retry-After`, `5xx` backoff, offline queue. Never re-ask because a request failed — [consent-workflow#4-submit-the-choice](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/consent-workflow.md#4-submit-the-choice), [overview#error-codes](https://github.com/axeptio/headless-cmp-client/blob/master/docs/api-reference/overview.md#error-codes).
6. **Cache, ask again, clear:** [consent-workflow#5-keep-the-cache-in-step](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/consent-workflow.md#5-keep-the-cache-in-step), [consent-workflow#when-to-ask-again](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/consent-workflow.md#when-to-ask-again), [consent-workflow#clear-consent](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/consent-workflow.md#clear-consent).
7. **Vendor SDKs:** start only when on, stop when switched off; forward Google Consent Mode to the Google SDK; add a "Manage consent" entry — [screens#manage-consent](https://github.com/axeptio/headless-cmp-client/blob/master/docs/ui/screens.md#manage-consent), [screens#google-consent-mode-step](https://github.com/axeptio/headless-cmp-client/blob/master/docs/ui/screens.md#google-consent-mode-step).
8. **Events.** Ask the user whether the app sends analytics, and whether Axeptio turned on server events for the project. Send only where policy and consent allow:
   - `X-Mobile-Platform: headless` is the events **HTTP header**; the consent body's `headers.x-mobile-platform` (for example `react-native`) is stored metadata, not an HTTP header.
   - The API will stop accepting headless client events (server-side emission replaces them; no date set) — [events](https://github.com/axeptio/headless-cmp-client/blob/master/docs/api-reference/events.md). Do not build more on this path than the user needs today.
   - Send the headers and types in [events](https://github.com/axeptio/headless-cmp-client/blob/master/docs/api-reference/events.md); use widget names, not legacy ones.
   - With server events on, the server records `cookies:loaded`, outcomes and `cookies:open` — [events#server-emitted-events](https://github.com/axeptio/headless-cmp-client/blob/master/docs/api-reference/events.md#server-emitted-events).
9. **Responses:** ignore unknown fields, keep an app default for every optional field — [overview#response-fields](https://github.com/axeptio/headless-cmp-client/blob/master/docs/api-reference/overview.md#response-fields), [screens#labels-images-and-layout](https://github.com/axeptio/headless-cmp-client/blob/master/docs/ui/screens.md#labels-images-and-layout).
10. **Deprecations:** log `Deprecation` / `Sunset` headers; watch the changelog — [changelog#recommended-client-policy](https://github.com/axeptio/headless-cmp-client/blob/master/docs/api-reference/changelog.md#recommended-client-policy).

## webview — share consent with web pages (add-on)

1. Reuse the stored consent token as `axeptio_token`, never the bearer. Sharing only works with consents submitted to production — [webview-consent-sharing#the-one-rule-reuse-the-same-token](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/webview-consent-sharing.md#the-one-rule-reuse-the-same-token).
2. Build the URL with the guide's helper rules — [webview-consent-sharing#building-the-url](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/webview-consent-sharing.md#building-the-url). SDK apps read `axeptioToken` / `getAxeptioToken`.
3. Match the production store, the `cookies` collection and the page's `configId` — [webview-consent-sharing#requirements](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/webview-consent-sharing.md#requirements).
4. In the web page, listen through `window._axcb` — [webview-consent-sharing#listening-for-consent-inside-the-web-page](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/webview-consent-sharing.md#listening-for-consent-inside-the-web-page).

## Brands rules from the guide

Apply these; they match the web widget and the native SDKs.

- `accept`: `true` only when every counted choice is on. Counted = every vendor except `info` step vendors, plus the 4 Google signals when the block is sent. A partial choice is `false`. When `info` step vendors are the only vendors and there is no Google Consent Mode step, only Accept all sends `true`; Save sends `false`. — [screens#buttons-and-what-they-send](https://github.com/axeptio/headless-cmp-client/blob/master/docs/ui/screens.md#buttons-and-what-they-send), [consent-model#accept](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/consent-model.md#accept).
- Read-only steps: `info` vendors always `true` (Reject all included) and not counted; `partners` vendors `true` only on Accept all. No switch and no "always on" label — [screens#purpose-steps-layout-and-read-only-steps](https://github.com/axeptio/headless-cmp-client/blob/master/docs/ui/screens.md#purpose-steps-layout-and-read-only-steps).
- Google Consent Mode: inside `preferences`, `version: 2` and exactly `analytics_storage`, `ad_storage`, `ad_user_data`, `ad_personalization`, from the Consent Mode step switches, untouched = `denied`. Send the block only when `googleConsentMode.display` is `true`; never the other 3 signals, never derived from categories. `position: "last"` puts the step last, anything else right after the welcome screen — [screens#google-consent-mode-step](https://github.com/axeptio/headless-cmp-client/blob/master/docs/ui/screens.md#google-consent-mode-step), [consent-model#google-consent-mode-v2](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/consent-model.md#google-consent-mode-v2).
- Buttons and welcome settings: labels on each `configurations[]` entry's `buttons`, with a local fallback; `dismiss` labels Reject all; Continue without consent sends the Reject all consent. Absent settings take the back-office defaults (`allowOptOut`, `sameWeightForAcceptAndRejectButtons`, `showPurposes` `true`; `showContinueWithoutConsent` `false`; `discardConsentPosition` `top`; `discardConsentExpiration` `session`) — [screens#labels-images-and-layout](https://github.com/axeptio/headless-cmp-client/blob/master/docs/ui/screens.md#labels-images-and-layout).
- Category fields (mobile API 0.29.0), as the web widget: show a switch that turns all of a category's vendors on or off only when its `showToggleAllSwitch` is `true`; draw its illustration at `imageSize` (`small`, `medium` or `large`), `large` when absent — `GET /mobile/changelog`, entries `msk-539-categories-show-toggle-all-switch` and `msk-562-categories-image-size`.
- After Continue without consent, ask again per `discardConsentExpiration` (`page` is web-only, with no mobile rule) — [consent-workflow#when-to-ask-again](https://github.com/axeptio/headless-cmp-client/blob/master/docs/getting-started/consent-workflow.md#when-to-ask-again).

## Guide gaps (decide, then report in the summary)

The guide does not yet define these. Make the choice the user approves, and list it under **guide gaps** in your summary:

- `hiddenVendors`: the guide says to ask Axeptio.
- No vendor SDK, no Google SDK or no sign-out in the app: leave one clearly named hook, for example `applyConsent()` or `clearConsent()`, and list it as a placeholder.
