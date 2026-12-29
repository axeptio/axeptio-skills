# Known issues

Defects on Axeptio's side, as of **2026-12-29**. They are **never user findings**. List the ones that apply under **Known issues** in the report, with their status. List an item when the app calls the endpoint or uses the feature it names (headless), or when the app's SDK version is in the affected range (SDK).

An item counts as fixed when `GET /mobile/changelog` has a `fix` entry for the same endpoint dated after 2026-12-29, or when the SDK release notes name the fix. A defect of the Swagger itself also counts as fixed when the production Swagger (`https://headless-api.axeptio.tech/mobile/swagger.json`) no longer shows the defect; its `info.version` is the fix version when the changelog has no entry. Then move it to **Info** as "fixed upstream in <version>" and check whether the app still carries a workaround for it.

Status: a version = fixed in that release: a mobile API version (for example `0.28.0`) in **Headless API**, an SDK version (for example `1.5.0`) in the SDK sections · `next` = fix in the next release (number not assigned yet) · `unscheduled` = known, no fix planned yet.

## Headless API (`/mobile/*`)

| ID    | Flow   | Behaviour an app developer sees                                                                                                                                                                                  | Status      | Applies when / rule                                                                                                                                                                                                                                         |
| ----- | ------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| KI-01 | Both   | With server events on, the server never emits `cookies:open` for a first-time headless visitor: the consent read answers `200 {"accept":false}`, not `404`                                                       | 0.28.0      | A missing client `cookies:open` is not a finding; do not tell the developer to add it                                                                                                                                                                       |
| KI-02 | Both   | Swagger for `POST /mobile/analytics/evts` listed wrong `type` and `source` values, and its example sent `cookies:loaded`, `cookies:open`, `cookies:consent:*`                                                    | 0.29.0      | Code that copied the older Swagger example gets this note, not a finding. Trust the guide's event pages. Read in the production Swagger 0.29.0; the changelog has no entry for it                                                                           |
| KI-03 | Both   | Headless batches reject `app_att_authorized` (`app_att_denied` is accepted)                                                                                                                                      | 0.28.0      | `app_att_authorized` → this note. Other native-only types stay EVT-03                                                                                                                                                                                       |
| KI-04 | Both   | Swagger marks `service` and `identifier` optional on the consent read; the API requires both (`400`)                                                                                                             | unscheduled | Code missing them is still FLOW-02                                                                                                                                                                                                                          |
| KI-05 | Both   | Swagger shows `/mobile/auth/me` returning `valid` (it returns `authorized`) and `/mobile/health` without auth (it needs a bearer)                                                                                | unscheduled | Note only                                                                                                                                                                                                                                                   |
| KI-06 | Brands | `GET /mobile/configurations?lang=`: opt-out screen texts resolve only for en and fr; other languages fall back to English                                                                                        | unscheduled | Note when the app passes another `lang`                                                                                                                                                                                                                     |
| KI-07 | Brands | Google Consent Mode step texts are served in English for every language except en and fr                                                                                                                         | unscheduled | Note when GCM is on and the app is not en/fr                                                                                                                                                                                                                |
| KI-08 | TCF    | The back-office "manage cookies" label is ignored; the default text is always served                                                                                                                             | 0.29.0      | Note only                                                                                                                                                                                                                                                   |
| KI-09 | TCF    | A project with the legacy boolean Google Consent Mode setting shows Consent Mode off to SDKs, while the web TCF CMP shows it on                                                                                  | unscheduled | Note only                                                                                                                                                                                                                                                   |
| KI-10 | Brands | With server events on, the outcome event counts every vendor in `preferences.vendors`, `info` step vendors included: a Reject all on a configuration with an `info` step is emitted as `cookies:consent:partial` | unscheduled | The app's configuration has an `info` step and server events are on. Report as Info, never as an app defect — [events#server-emitted-events](https://github.com/axeptio/headless-cmp-client/blob/master/docs/api-reference/events.md#server-emitted-events) |

## iOS SDK (`native-ios-sdk`)

A version = fixed in that SDK release.

| ID     | Flow   | Affects     | Behaviour                                                                                                                                 | Status      |
| ------ | ------ | ----------- | ----------------------------------------------------------------------------------------------------------------------------------------- | ----------- |
| KI-I01 | Brands | ≤ 1.4.1     | Button labels customised in the back office are ignored; built-in texts shown                                                             | 1.5.0       |
| KI-I02 | Brands | ≤ 1.4.1     | The welcome screen's top title (small line above the title) is not shown                                                                  | 1.5.0       |
| KI-I03 | Brands | ≤ 1.4.1     | The welcome illustration is always full width at 180pt; the configuration's image size is not read                                        | 1.5.0       |
| KI-I04 | Brands | ≤ 1.6.0     | A failed consent POST retried later is rebuilt from the vendor list at retry time; renamed or removed vendors can change keys or `accept` | unscheduled |
| KI-I05 | Brands | 1.4.1–1.6.0 | With Google Consent Mode on, if vendor data fails to load offline, no fail-closed Consent Mode update is sent                             | unscheduled |
| KI-I06 | TCF    | ≤ 1.4.1     | A partial choice is recorded in Axeptio with `accept: true`; the TC string on the device is correct                                       | 1.5.0       |
| KI-I07 | TCF    | 1.4.1       | The consent record carries no per-vendor map and no configuration name                                                                    | 1.5.0       |
| KI-I08 | TCF    | 1.4.1       | The TC string has no disclosed-vendors segment; consent and legitimate-interest bits are correct                                          | 1.5.0       |
| KI-I09 | TCF    | 1.4.1–1.6.0 | German wording "In dieser App" differs from the web CMP                                                                                   | unscheduled |
| KI-I10 | Both   | 1.4.1       | Apps using both Brands and TCF share one consent timestamp, so TCF renewal and expiry dates can be wrong                                  | 1.5.0       |
| KI-I11 | Both   | ≤ 1.5.0     | A policy link with no scheme (`www.example.com`) or a malformed one is passed to the system to open; since 1.6.0 the tap does nothing     | 1.6.0       |
| KI-I12 | Both   | ≤ 1.5.0     | Debug builds stop on an assertion when the user cancels the HealthKit sheet; Release builds are not affected                              | 1.6.0       |
| KI-I13 | Brands | 1.5.0       | On a GPP banner, the partners screen shows consent buttons; the web widget shows only Back                                                | 1.6.0       |

## Android SDK (`native-android-sdk`)

A version = fixed in that SDK release.

| ID     | Flow   | Affects     | Behaviour                                                                                                                               | Status      |
| ------ | ------ | ----------- | --------------------------------------------------------------------------------------------------------------------------------------- | ----------- |
| KI-A01 | TCF    | 1.2.0–1.4.1 | A partial choice is recorded in Axeptio with `accept: true`; the app's consent and `IABTCF_*` keys are correct                          | 1.5.0       |
| KI-A02 | TCF    | ≤ 1.4.1     | Consent records from the app list no vendors and no status in the back-office consent registry                                          | 1.5.0       |
| KI-A03 | Brands | ≤ 1.4.1     | Button labels customised in the back office are ignored; built-in texts shown                                                           | 1.5.0       |
| KI-A04 | Brands | ≤ 1.4.1     | The welcome screen's top title (small line above the title) is not shown                                                                | 1.5.0       |
| KI-A05 | Both   | ≤ 1.4.1     | Crash (`ActivityNotFoundException`) when a link in the consent screen is tapped on a device with no browser and no Custom Tabs provider | 1.5.0       |
| KI-A08 | Brands | ≤ 1.6.0     | Pressing Back twice quickly right after "Let me choose" can leave the choices screen open; nothing is saved                             | unscheduled |
| KI-A09 | Brands | ≤ 1.6.0     | Unsaved toggles reset if the resolved configuration changes while the choices screen is open                                            | unscheduled |
| KI-A10 | Brands | ≤ 1.5.0     | A category image that is not square is cropped to a square on the choices screen                                                        | 1.6.0       |
| KI-A11 | Both   | ≤ 1.5.0     | A link with no scheme (`www.example.com`), a malformed or an empty one opens a Custom Tab; since 1.6.0 the tap does nothing             | 1.6.0       |
| KI-A12 | Brands | 1.5.0       | On a GPP banner, the partners screen shows consent buttons; the web widget shows only Back                                              | 1.6.0       |

KI-A08 in 1.5.0 and 1.6.0 comes from reading the navigation code, which did not change since 1.4.1. It was not reproduced on a device.

KI-A06 and KI-A07 are retired; do not reuse the IDs. They described the Google Consent Mode "?" help icon, and no released version has these defects: 1.4.0 already hides the icon when the link is empty and uses the theme colours in dark mode.

Behaviour changes (not defects) in SDK 1.6.0:

- Both: a Brands category shows "Toggle all" only when its step turns the option on in the back office (`showToggleAllSwitch`). It is hidden when the option is off or missing. The vendor switches and the Google Consent Mode step's "Toggle all" do not change.
- Both: a Brands category image draws at its back-office size: small, medium or large is a square of 38, 46 or 57 (dp on Android, pt on iOS). A missing or unknown size keeps 57.
- iOS: `.all` skips the permissions step once every requested permission is answered, as Android does since 1.5.0. A denied permission counts as answered; Skip or Continue without the system prompt does not. `.permissionsOnly` always shows the step.
- Android: the `VendorCategory` constructor and `copy` of `io.axeptio:foundation-data-configuration` have two new parameters (`showToggleAllSwitch`, `illustrationSize`). Code that calls them must be recompiled.

Behaviour changes (not defects) in SDK 1.5.0:

- A Brands illustration with no size draws at 120 dp square instead of full width 180 dp.
- Android: reopening the flow skips the permissions step once every permission is answered — [native-android#show-consent](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-android.md#show-consent).
- iOS: `.cookieOnly` reopens only the cookie choices, with no ATT or permission steps; `.all` and `.cookieAndAttOnly` show the ATT pre-screen only while the ATT status is not determined. `.cookieOnly` needs 1.5.0 or later — [native-ios#show-consent](https://github.com/axeptio/headless-cmp-client/blob/master/docs/guides/native-ios.md#show-consent).

## Guide gaps (not checkable yet)

None at the pinned guide tag.
