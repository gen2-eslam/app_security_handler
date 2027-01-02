# 2. Research

Read on 2027-01-02, without any login. No video was watched and no lab was done. The facts are in our own words.

Each source has one status: **fully reviewed**, **partially accessible** (only a part could be, or was, read),
**description only**, **unavailable**, or **supplemented by** another source.

## Hextree

| Source | Status | What it gives |
| --- | --- | --- |
| [hextree.io](https://www.hextree.io/) | description only | A landing page. |
| [/courses](https://www.hextree.io/courses) | description only | Titles and short texts of some courses. |
| [Android map](https://app.hextree.io/map/android) | supplemented by developer.android.com and OWASP | A JavaScript shell. Its data has titles and short descriptions: intent attack surface (redirects, hijacking, deep links), permissions, services, receivers, storage, content and file providers, WebViews and Custom Tabs. We used that list as a checklist of topics. |
| [Labs](https://app.hextree.io/labs) | unavailable | Only names of categories without an account. |

## Android: risks

All under `https://developer.android.com/privacy-and-security/risks/`.

| Page | Status | What matters here |
| --- | --- | --- |
| [intent-redirection](https://developer.android.com/privacy-and-security/risks/intent-redirection) | fully reviewed | Check the target and the four URI grant flags of an intent that came inside another one. `getCallingActivity()` is no proof of the sender. |
| [pending-intent](https://developer.android.com/privacy-and-security/risks/pending-intent) | fully reviewed | Immutable, with an explicit component. `FLAG_ONE_SHOT` stops a second use. |
| [sender-of-pending-intents](https://developer.android.com/privacy-and-security/risks/sender-of-pending-intents) | fully reviewed | The creator of a PendingIntent is not always its sender. |
| [implicit-intent-hijacking](https://developer.android.com/privacy-and-security/risks/implicit-intent-hijacking) | fully reviewed | Name the package or component, and put no secrets in implicit intents. |
| [android-exported](https://developer.android.com/privacy-and-security/risks/android-exported), [access-control-to-exported-components](https://developer.android.com/privacy-and-security/risks/access-control-to-exported-components) | fully reviewed | Always write `exported`. Use `signature` permissions between own apps. |
| [custom-permissions](https://developer.android.com/privacy-and-security/risks/custom-permissions) | fully reviewed | Another app can claim a permission that is misspelled or not defined. |
| [insecure-broadcast-receiver](https://developer.android.com/privacy-and-security/risks/insecure-broadcast-receiver) | fully reviewed | An open receiver takes input from every app. |
| [tapjacking](https://developer.android.com/privacy-and-security/risks/tapjacking) | fully reviewed | Android 12 blocks many touches through overlays, but not through nearly transparent ones. Nothing protects partly covered windows by default. |
| [insecure-webview-native-bridges](https://developer.android.com/privacy-and-security/risks/insecure-webview-native-bridges) | fully reviewed | `addJavascriptInterface` reaches every frame and cannot tell who calls. |
| [unsafe-uri-loading](https://developer.android.com/privacy-and-security/risks/unsafe-uri-loading) | fully reviewed | Compare the whole scheme and host. Prefix, suffix and regex checks fail. |
| [webview-unsafe-file-inclusion](https://developer.android.com/privacy-and-security/risks/webview-unsafe-file-inclusion) | fully reviewed | Use `WebViewAssetLoader` for local pages; turn file and content access off. |
| [content-resolver](https://developer.android.com/privacy-and-security/risks/content-resolver) | fully reviewed | A URI from outside can make the app read its own private file. Check the opened file, not only the text of the URI. |
| [file-providers](https://developer.android.com/privacy-and-security/risks/file-providers) | fully reviewed | No `root-path`, no `.` or `/` as a path. |
| [untrustworthy-contentprovider-provided-filename](https://developer.android.com/privacy-and-security/risks/untrustworthy-contentprovider-provided-filename) | fully reviewed | Never save under a name from another app. |
| `unsafe-deeplinks` | unavailable | 404. The page is the next one. |
| [unsafe-use-of-deeplinks](https://developer.android.com/privacy-and-security/risks/unsafe-use-of-deeplinks) | fully reviewed | Several apps can claim one link. Allow known parameters and check that the user is signed in. |
| [secure-clipboard-handling](https://developer.android.com/privacy-and-security/risks/secure-clipboard-handling) | fully reviewed | Apps in the background cannot read it since Android 10. |
| [backup-best-practices](https://developer.android.com/privacy-and-security/risks/backup-best-practices) | fully reviewed | Android 12+ has its own rules, with a separate part for device transfer. |
| [strandhogg](https://developer.android.com/privacy-and-security/risks/strandhogg) | fully reviewed | Fixed from API 30, the minSdk of this package. |
| sticky-broadcast, cross-app-scripting, path-traversal, unsafe-deserialization | partially accessible | Downloaded, not studied. Nothing here depends on them. |

## Android: behaviour by version

| Version | Status | What matters here |
| --- | --- | --- |
| [12](https://developer.android.com/about/versions/12/behavior-changes-12) (target 31) | fully reviewed | `exported` is required with an intent filter. A PendingIntent has to say whether it is mutable. |
| [13](https://developer.android.com/about/versions/13/behavior-changes-13) | fully reviewed | Brings the flags for receivers registered at run time. |
| [14](https://developer.android.com/about/versions/14/behavior-changes-14) (target 34) | fully reviewed | Those flags are required, except for broadcasts that only the system sends. Implicit intents no longer reach own components that are not exported. A mutable PendingIntent with an implicit intent throws. |
| [15](https://developer.android.com/about/versions/15/behavior-changes-15) | fully reviewed | Stricter rules for starting activities through a PendingIntent. |
| [16](https://developer.android.com/about/versions/16/behavior-changes-all) | fully reviewed | Protection against intent redirection is on for all apps. An app can turn it off for one intent. `intentMatchingFlags` is opt-in. |
| [17](https://developer.android.com/about/versions/17/behavior-changes-17) | fully reviewed | Certificate transparency by default. Android will later stop giving URI access by itself for shared files. |

## Android: reference

| Source | Status | What matters here |
| --- | --- | --- |
| [IntentSanitizer.Builder](https://developer.android.com/reference/androidx/core/content/IntentSanitizer.Builder) | fully reviewed, with its source | See the traps below. |
| [FileProvider](https://developer.android.com/reference/androidx/core/content/FileProvider) | fully reviewed | Not exported, with URI grants. A grant to an activity ends with its stack. |
| [App Links](https://developer.android.com/training/app-links), [verification](https://developer.android.com/training/app-links/verify-applinks) | fully reviewed | On Android 11 and older **every** host in the filters has to verify. From Android 12 an app can ask for the state of each host. |
| [AIDL](https://developer.android.com/develop/background-work/services/aidl), [Binder](https://developer.android.com/reference/android/os/Binder) | partially accessible | Calls come on several threads. Outside a call `getCallingUid()` gives the own uid, so `getCallingUidOrThrow()` is safer. The pid proves nothing. |
| [Broadcasts](https://developer.android.com/develop/background-work/background-tasks/broadcasts) | fully reviewed | Limit who can send and who can receive. Names of actions are global. |
| [Activity](https://developer.android.com/reference/android/app/Activity), [ComponentCaller](https://developer.android.com/reference/android/app/ComponentCaller) | partially accessible | The methods about callers. The referrer can be faked. `getLaunchedFromPackage()` (34) and `ComponentCaller` (35) give a name only if the sender shares it, has the same uid or is part of the system. Android 17 adds direct `startActivityForResult` for the first. |
| [WebSettings](https://developer.android.com/reference/android/webkit/WebSettings) | partially accessible | File access is on by default up to target 29 and off from 30. Content access is on by default up to target 37. JavaScript is off. |
| [Native bridges](https://developer.android.com/develop/ui/views/layout/webapps/native-api-access-jsbridge), [WebViewCompat](https://developer.android.com/reference/androidx/webkit/WebViewCompat) | partially accessible | `addWebMessageListener` takes a list of origins, and gives the origin and the main frame flag with each message. |
| [Window](https://developer.android.com/reference/android/view/Window#setHideOverlayWindows(boolean)), [MotionEvent](https://developer.android.com/reference/android/view/MotionEvent#FLAG_WINDOW_IS_PARTIALLY_OBSCURED) | partially accessible | Only windows that are not from the system are hidden. The partial flag exists since API 29. |
| [AccessibilityServiceInfo](https://developer.android.com/reference/android/accessibilityservice/AccessibilityServiceInfo#isAccessibilityTool()) | partially accessible | The service declares itself a tool. |
| [Auto backup](https://developer.android.com/identity/data/autobackup) | fully reviewed | `allowBackup="false"` stops cloud backups. For apps that target Android 12+, devices of some manufacturers still allow device transfers. |
| [Network security configuration](https://developer.android.com/privacy-and-security/security-config) | partially accessible | http can be allowed or forbidden for each domain. |
| [Custom Tabs](https://developer.chrome.com/docs/android/custom-tabs) | fully reviewed | The user's browser, with its cookies. The app cannot read the page. |
| [Play Integrity verdicts](https://developer.android.com/google/play/integrity/verdicts) | fully reviewed | See below. |

### Traps in IntentSanitizer

From the source of androidx.core:

- Everything is forbidden until it is allowed. `build()` throws unless you allow any component or some components, and not both.
- `allowAnyComponent` only accepts an intent **without** a component.
- `allowComponentWithPackage` and `allowPackage` are two different things. The first reads the package of the component without a
  null check: an intent without a component gives a `NullPointerException`, not a `SecurityException`.
- An allowed extra is copied as it is. An `Intent` in an extra is **not** checked inside.
- The messages contain the rejected values. Logging them leaks data.
- `sanitizeByFiltering` goes on with what is left. For a request that matters, rejecting is clearer.

`androidx.core` is not a dependency of this package itself.

### Play Integrity: access risk

- `environmentDetails.appAccessRiskVerdict.appsDetected` holds `KNOWN_` or `UNKNOWN_` with `INSTALLED`, `CAPTURING`, `CONTROLLING`
  or `OVERLAYS`. Known means from Google Play or the system.
- If it is missing or `{}`, it was **not evaluated**. That is not a clean answer.
- `environmentDetails.playProtectVerdict`: `NO_ISSUES`, `NO_DATA`, `POSSIBLE_RISK` (Play Protect is off), `MEDIUM_RISK`, `HIGH_RISK`,
  `UNEVALUATED`.
- Both have to be turned on in the Play Console. Only the server can read them.
- Apps in another profile always count as unknown. Accessibility services that Google verified are left out.

## Apple

Read through the JSON behind the pages.

| Source | Status | What matters here |
| --- | --- | --- |
| [Universal links in an app](https://developer.apple.com/documentation/xcode/supporting-universal-links-in-your-app) | fully reviewed | Check every parameter, and do not let a link delete or show private data. |
| [Custom URL scheme](https://developer.apple.com/documentation/xcode/defining-a-custom-url-scheme-for-your-app) | fully reviewed | Several apps can have the same scheme; which one opens is not defined. |
| [Associated domains](https://developer.apple.com/documentation/xcode/supporting-associated-domains) | fully reviewed | The file has to be on https without a redirect. `?mode=` is for development. |
| [sourceApplication](https://developer.apple.com/documentation/uikit/uiapplication/openurloptionskey/sourceapplication) | fully reviewed | Only filled for apps of the same team, else nil. Nil means unknown. |
| [WKWebView](https://developer.apple.com/documentation/webkit/wkwebview), [WKScriptMessage](https://developer.apple.com/documentation/webkit/wkscriptmessage), [WKFrameInfo](https://developer.apple.com/documentation/webkit/wkframeinfo), [WKSecurityOrigin](https://developer.apple.com/documentation/webkit/wksecurityorigin) | description only | Each message has a frame, with its origin and whether it is the main one. Apple does not check them for the app. |
| [isInspectable](https://developer.apple.com/documentation/webkit/wkwebview/isinspectable), [App-bound domains](https://developer.apple.com/documentation/webkit/wkwebviewconfiguration/limitsnavigationstoappbounddomains) | description only | Inspection is off by default since iOS 16.4. Navigation can be limited since iOS 14. |
| [App Intents](https://developer.apple.com/documentation/appintents), [authenticationPolicy](https://developer.apple.com/documentation/appintents/appintent/authenticationpolicy) | partially accessible | By default an intent runs without authentication, also on a locked device. |
| [App Groups](https://developer.apple.com/documentation/xcode/configuring-app-groups) | fully reviewed | Shared files and IPC within a team. They also work as keychain groups. |
| [Keychain sharing](https://developer.apple.com/documentation/security/sharing-access-to-keychain-items-among-a-collection-of-apps) | fully reviewed | New items go to the first group unless the app names one. |
| [UIPasteboard](https://developer.apple.com/documentation/uikit/uipasteboard) | fully reviewed | iOS 14+ tells the user about a read without a clear action. |
| [Extension points](https://developer.apple.com/documentation/uikit/uiapplicationdelegate/application(_:shouldallowextensionpointidentifier:)) | fully reviewed | An app can only refuse keyboards. |
| [UIScreen.isCaptured](https://developer.apple.com/documentation/uikit/uiscreen/iscaptured), [sceneCaptureState](https://developer.apple.com/documentation/uikit/uitraitcollection/scenecapturestate) | fully reviewed | The first is deprecated in iOS 27. The second exists since iOS 17. |

## OWASP

| Source | Status | What matters here |
| --- | --- | --- |
| [MASVS](https://mas.owasp.org/MASVS/) control pages | fully reviewed | See [the mapping](04-owasp-mapping.md). |
| [MASWE](https://mas.owasp.org/MASWE/), [MASTG tests](https://mas.owasp.org/MASTG/tests/) | partially accessible | The lists were read. Only MASWE-0018 and four tests were opened. |
| MASTG-TEST-0403 | fully reviewed | Names Flutter as a case where a static test for sensitive views can miss things. |
| MASTG-TEST-0371 | fully reviewed | Confirms that the source app is only known within a team. |

## Source code

| Source | Status | What matters here |
| --- | --- | --- |
| Flutter 3.47.6 engine: `FlutterActivity`, its delegate, `FlutterAppDelegate` | partially accessible | The parts about intents and links were read. See problems 7 and 8 in [the audit](01-repository-audit.md). |
| AOSP 15: `ApplicationConfig`, `AccessibilityInteractionController` | partially accessible | Only the methods named in the audit. |
