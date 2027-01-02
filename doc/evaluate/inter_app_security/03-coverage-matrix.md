# 3. Coverage matrix

"Before" is the state in [the audit](01-repository-audit.md). Sources are in [the research](02-research.md). "Approach" is
what can work, not what is done. Priority: P1 first, P3 last.

| Topic | Source | Before | Android | iOS | What is missing | Approach | Priority |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Incoming intents, exported components | android-exported, access-control | Partial: `exported:` | Action, extras and data come from anyone | No equivalent | Launcher activity, Flutter's `route` extras, checks of the input | Build-time audit; explicit integration in native code | P1 |
| Intent redirection | intent-redirection | None | Android 16 protects by default; older ones do not | No equivalent | Checking an intent that came in another one | Explicit integration; guidance | P1 |
| Implicit intents | implicit-intent-hijacking | None | Another app can receive them | No equivalent | Find them in the app's code | Guidance; build-time audit (weak) | P2 |
| PendingIntent | pending-intent, Android 12, 14 | None | Immutable, explicit, one shot | No equivalent | A safe way to create one | Explicit integration; guidance | P1 |
| IPC, callers | Activity, ComponentCaller | None | The caller is often unknown before Android 15, and later needs consent or conditions | Only apps of the same team are named | A caller check where unknown is not trusted | Explicit integration; platform limit | P2 |
| Binder, AIDL | AIDL | `exported:` lists open services | `getCallingUidOrThrow()` in the transaction | No equivalent for apps | A caller check for each call | Explicit integration; guidance | P2 |
| Broadcasts | broadcasts, Android 14 | `exported:`, manifest only | Flags for receivers registered at run time | No equivalent | Receivers registered in code | Explicit integration; guidance | P2 |
| Content providers | content-resolver, filename risk | `exported:` if read or write is open | Input URIs can point to the app's own files | Security-scoped URLs | Checks of incoming URIs and file names | Explicit integration; guidance | P2 |
| FileProvider | file-providers | Only if it is exported | Broad paths give away files | No equivalent | Look at the paths XML | Build-time audit | P1 |
| Custom permissions | custom-permissions | Undefined counted as safe | Define, `signature`, no typos | No equivalent | Report undefined permissions | Build-time audit; fix the detector | P1 |
| Permissions of the app | Hextree titles, MASWE-0066 | None | Too many or dangerous ones | Purpose texts | A list to review | Build-time audit; guidance | P3 |
| Deep links, custom scheme | unsafe-use-of-deeplinks; Apple | None | Any app can claim and send them | The same | Allow list for scheme, host, path, parameters | Runtime prevention by explicit integration; audit | P1 |
| Verified links | app-links; Apple | None | `autoVerify`, and the state at run time from Android 12 | Associated domains | Check of the setup. The sender stays unknown | Build-time audit; backend hosts the files | P1 |
| WebView loading | unsafe-uri-loading | None | Check the whole scheme and host | The same, with a navigation delegate | One policy for addresses | Runtime prevention by explicit integration | P1 |
| WebView bridge | native-bridges, WKScriptMessage | None | Old bridges reach every frame | Check main frame and origin | A check for each message | Runtime prevention by explicit integration | P1 |
| WebView files | WebSettings, file inclusion | None | File access is off from target 30, content access on up to target 37 | Narrow `allowingReadAccessTo` | Safe settings | Explicit integration; guidance | P2 |
| Custom Tabs | Custom Tabs overview | None | Runs in the browser; the app cannot look inside | `SFSafariViewController`, `ASWebAuthenticationSession` | When to use which. The way back is a link | Guidance; platform limit | P3 |
| Overlays, tapjacking | tapjacking | Good from Android 12 | No protection for partly covered windows on Android 11 | Apps cannot draw over others | Read the partial flag; say it in the docs | Runtime prevention | P2 |
| Accessibility | tapjacking, AccessibilityServiceInfo | Detection and blocking | The tool label can be false | Apps cannot do it | Say the limit; TalkBack before Android 14 | Runtime detection and prevention; platform limit | P2 |
| Keyboards | Apple extension point | Good | Detection only; no official block | Can be refused | Nothing large | Runtime detection, prevention on iOS | P3 |
| Screen capture | MASWE-0038 | Good | Block | Cover, no official block | `sceneCaptureState` on iOS 17+ | Runtime prevention; platform limit | P3 |
| App access risk | Play Integrity verdicts | Guidance only | Apps that capture, control or overlay, now | Apple has nothing like it | Fields in the answer of the server | Backend, then `RiskPolicy` | P1 |
| Play Protect | Play Integrity verdicts | Guidance only | On or off, and the risk it found | None | The same | Backend | P2 |
| Storage | external storage, MASVS-STORAGE | `fileSharing`, `backup` | App folder by default; shared storage is open | Files in Documents if sharing is on | What the app writes, and how | Guidance; the app encrypts with Keystore or Keychain | P2 |
| Backup | auto backup, best practices | `backup` only | Two rule files, and device transfer | Exclude each file | Check `dataExtractionRules` | Build-time audit | P1 |
| Clipboard, pasteboard | clipboard risk, UIPasteboard | Good for own copies | The app in front and the keyboard can read | `localOnly` and expiry by the system | Pasted text is untrusted input | Runtime prevention; platform limit | P3 |
| iOS URL schemes | Apple custom scheme | None | – | Two apps can have the same one; the winner is not defined | List them | Runtime detection, build-time audit | P1 |
| App Intents, Shortcuts | App Intents | None | Shortcuts are intents: same rules | Runs without authentication by default, also while locked | A policy on each sensitive intent | Guidance; native integration | P2 |
| App Groups | App Groups | None | – | Shared with apps and extensions of the team | Find them; no secrets in plain text | Build-time audit; guidance | P2 |
| Keychain groups | Keychain sharing | None | – | New items can land in the shared group | Set the group for each item | Build-time audit; guidance | P2 |
| Documents, opening in place | Info.plist key | `fileSharing` only | – | Other apps reach files in Documents | Look at the other keys | Runtime detection, build-time audit | P2 |
| iOS extensions | Apple extension point | Keyboards only | – | Only keyboards can be refused | – | Platform limit | P3 |
| Own task, StrandHogg | strandhogg | By minSdk 30 | Fixed from API 30 | – | – | Operating system | P3 |

## What no SDK can do

- It cannot check an entry point that does not call it. Adding the plugin protects no component by itself.
- It cannot name the sender of a link. Verification proves which app **receives** it.
- It cannot look into a browser, a Custom Tab or the private data of other apps.
- It cannot make a trusted answer on the device. What counts has to be decided on the server.
