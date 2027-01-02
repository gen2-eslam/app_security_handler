# 1. Repository audit: the state before this work

State: git HEAD `9373ba4` (1.11.0) plus the uncommitted memory integrity work. Line numbers are from that
state. Code that was added later for this initiative (`DeepLinkPolicy`, `WebViewPolicy`, the Android `ipc`
package, `lib/src/audit`, access risk signals) is not described here.

Method: reading the code, the Flutter 3.47.6 engine source, AOSP source and official pages. No test, build or
device was run for this file.

`A/` = `android/src/main/kotlin/com/appsecurity/app_security_handler/`,
`I/` = `ios/app_security_handler/Sources/app_security_handler/`.
Android minSdk 30, compileSdk 36 (`android/build.gradle.kts:48`, `:31`).

## Summary

- The package looked at the device, the process and the screen. It had **no code for data that comes from other
  apps**: no intent, PendingIntent, deep link, WebView, content URI or Binder support.
- The nearest thing was `insecureSettings`, which reads a few settings of the installed app.
- The screen protections are real prevention. Most other parts only detect.

## What exists

| Part | Where | What it does | What it does not cover |
| --- | --- | --- | --- |
| Insecure settings, Android | `A/threats/InsecureSettingsDetector.kt:25-83` | `backup`, `http`, `exported:<class>` from the merged manifest of the installed app. Skips launcher activities (`:40-46`, `:54`). No permission or a `normal` one counts as open (`:73-83`). | Intent filters, schemes, `autoVerify`, FileProvider paths, URI grants, receivers registered at run time, PendingIntents, WebView settings, backup rules, http per domain. What an exported component does with its input. |
| Insecure settings, iOS | `I/Threats/InsecureSettingsDetector.swift:14-43` | Info.plist only: ATS exceptions and `UIFileSharingEnabled`. | URL schemes, associated domains, document types, opening in place, entitlements, App Intents. |
| Accessibility | `A/threats/AccessibilityDetector.kt:27-54` | Enabled services that are not a system app, not trusted and not from a known store. | Malware that came from a store. What a service can do. iOS: `unknown`. |
| Keyboard | `A/threats/KeyboardDetector.kt:28-52` | The current default keyboard, same trust rules. iOS can refuse other keyboards (`I/Keyboard/KeyboardBlocker.swift:22-59`). | Other enabled keyboards, and what a trusted keyboard records. |
| Malware scan | `A/malware/MalwareScanner.kt`, `Signals.kt:19-32`, `SpecialAccess.kt:14-44` | Rules of the developer over the apps that Android shows, and six signals such as overlay and sms. | There is no malware list. Android hides many apps (`sawAllApps`, `MalwareScanner.kt:145-149`). It sees what an app **may** do, not that it captures the screen now. Other profiles. |
| Overlays | `A/windows/WindowProtection.kt:46-66` | Hides overlay windows of other apps, Android 12+. | System windows. Another activity of the app. |
| Obscured touches | `WindowProtection.kt:121-145` | Drops touches that went through another window. | Windows **beside** the touched point. |
| Screen control | `WindowProtection.kt:74-115` | Hides the content from accessibility services. Android 14+: only from services that are not declared as tools. | A service that declares itself a tool. |
| Recents | `WindowProtection.kt:148-165` | No picture in the recent apps, Android 13+. | Android 11 and 12. |
| Native windows | `A/windows/NativeWindowProtection.kt:30-130` | Copies the protections to dialogs, and leaves an app's own `FLAG_SECURE` alone (`:109-126`). | The moment before a dialog gets focus. Popups that never get it. |
| Registry and page | `A/windows/ScreenProtections.kt:22-56`, `lib/src/sensitive_page.dart:26-72` | Applies them again for each new activity. Counts who wants what. | The page holds them as long as it is in the tree, also while another page covers it. |
| Screenshots, recording | `A/screenshots/`, `A/recording/`, `I/Screenshots/`, `I/ScreenRecording/` | Block on Android (`FLAG_SECURE`). Detect from Android 14 (screenshots) and 15 (recording). iOS: cover while captured, and a layer trick that Apple does not document. | A camera, a rooted device. iOS has no official block. |
| Clipboard | `A/clipboard/SensitiveClipboard.kt:37-49`, `I/Clipboard/SensitiveClipboard.swift:7-13`, `lib/src/sensitive_clipboard.dart:18-44` | Marks a copy as sensitive and removes it later. iOS removes it by itself and keeps it on the device. | Reading before that. Normal text fields. Pasted input. On Android the timer is in Dart, so a killed app removes nothing. |
| Clones | `A/threats/MultiInstanceDetector.kt:20-30` | Data folder, user 999, package of the uid. | Work profile, other users, private space. iOS: `unknown`. |
| App integrity | `A/threats/AppIntegrityDetector.kt:26-54`, `I/Threats/AppIntegrityDetector.swift:22-41` | The package name and certificate, or bundle and team, of **this** app. | The identity of a caller. |
| Play Integrity | `A/integrity/PlayIntegrity.kt:28-100` | A standard request bound to the SHA-256 of the challenge. | `ServerVerdict` (`lib/src/server_verification.dart:119-163`) had no field for app access risk or Play Protect. Both were only guidance in `doc/server_verification.md`. |
| App Attest | `I/Integrity/AppAttest.swift:51-86` | Key, attestation and assertion per installation. | Jailbreaks, and what other apps do. |
| Memory integrity (uncommitted) | `A/threats/MemoryDetector.kt:17-47`, `I/Threats/MemoryDetector.swift:17-37`, `lib/src/memory_integrity.dart` | Changed code and tables inside the own process. Weak signs alone are no detection. | Anything that comes in through an official entry point. |
| Risk policy | `lib/src/risk_policy.dart:136-447` | Turns results into one outcome. Reports missing and old evidence. | There was no input for rejected requests or access risk. |
| Security gate | `lib/src/security_gate.dart` | Shows another screen. | It is no boundary: native code and links still run behind it. |
| Reporter | `lib/src/security_reporter.dart:53-101` | Sends events without details by default (`:58`), at most 100 waiting. | The queue is lost when the app closes. |
| Release check | `tool/check_release.dart` | Signer, debug key, native libraries, debuggable, mode of an APK. | Components, links, backup rules, iOS. |

## Confirmed problems

Confirmed in code or in an official page. None was tried on a device.

1. **`http` can be missed on Android.** `isCleartextTrafficPermitted()` without a host is false as soon as **one**
   domain forbids http, even if the base configuration allows it
   ([AOSP `ApplicationConfig`](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-15.0.0_r1/core/java/android/security/net/config/ApplicationConfig.java)).
   The detector uses that call (`InsecureSettingsDetector.kt:67`). An app that protects one domain looks clean.
   A build-time audit of the XML can see it.
2. **A permission that nobody defines counts as protection** (`InsecureSettingsDetector.kt:81-82`). Google says another
   app can define it ([custom permissions](https://developer.android.com/privacy-and-security/risks/custom-permissions)).
   This false negative is a wrong "safe" answer.
3. **Partly covered windows are not handled.** `filterTouchesWhenObscured` only reacts when the touch goes through the
   other window. `FLAG_WINDOW_IS_PARTIALLY_OBSCURED` is never read, and the docs do not say so. Overlay blocking
   closes most of this on Android 12+; Android 11 stays open.
4. **Hiding from accessibility services on Android 14+ trusts a label.** The service sets `isAccessibilityTool` itself in
   its metadata. Malware from outside a store can set it. The comments say "real accessibility tools"
   (`WindowProtection.kt:71`, `lib/src/app_security_handler.dart:645`).
5. **TalkBack users cannot use a `SensitivePage` on Android 11 to 13.** `ScreenProtection.standard` includes `screenControl`
   (`lib/src/screen_protection.dart:44-52`), which gives every service an empty window (`WindowProtection.kt:96-102`).
   It is documented, but it is the default.
6. **`allowBackup="false"` is not a full answer.** `doc/checks.md:599` gives it as the fix for `backup`. It may not turn off
   transfers from device to device for apps that target Android 12+: that depends on the manufacturer
   ([auto backup](https://developer.android.com/identity/data/autobackup)). `dataExtractionRules` is needed too,
   and the detector does not look at it.
7. **The launcher activity is never listed, but it takes input from every app.** For Flutter this matters:
   `FlutterActivity` reads the extras `route`, `dart_entrypoint`, `dart_entrypoint_args`, `cached_engine_id` and
   `background_mode` from the intent. `route` wins over the link, and works even if Flutter's deep links are off.
   This happens when the activity is created; `onNewIntent` only uses the link. **A policy for links in Dart does not
   see `route`.** The app has to clean the intent in native code.
8. **Flutter passes links to the router by default** on both platforms (`FlutterActivityLaunchConfigs.java:55-63`,
   `FlutterSharedApplication.mm:60-67`). Android passes the whole URI, not only its path.
9. **URL schemes are not reported on iOS**, although every other app can open them.
10. **Three rows of `doc/app_security_guide.md` have old OWASP groups:** MASWE-0055 (`:39`) and 0058 (`:42`) are now under
    RESILIENCE-2, and 0031 (`:43`) under PLATFORM-1.

## Suspicions, not proven

- Turning a protection off sets the accessibility values of the window back to the default
  (`WindowProtection.kt:96-102`, `:114`, `:127`). A delegate or value that the app set itself would be lost.
- Overlay blocking is set on the window of the Flutter activity. If an activity of another SDK covers it, overlays may
  come back.
- `UIScreen.main.isCaptured` (`I/ScreenRecording/ScreenCaptureObserver.swift:12`) may be wrong with several scenes. Apple
  deprecates it in iOS 27 and has `sceneCaptureState` since iOS 17.
- `accessibilityDataSensitive` on the window should also cover Flutter's semantics: Android checks the **host** view before it
  asks for virtual nodes in the paths that were read in AOSP 15. There is no device evidence in this repository.

## False positives to expect

- Accessibility and keyboard: honest tools that were installed without a store. `RiskPolicy` gives both moderate
  confidence, because they are not in `_weakThreats` (`lib/src/risk_policy.dart:321-335`).
- `exported:`: components of libraries that are open on purpose. `acceptedSettings` is for them.
- Obscured touches: honest overlays such as screen filters block taps.
- Signals of the malware scan: one alone is normal.

Details such as `app:<package>` say which apps a person has. They are personal data once
`SecurityReporter.includeDetails` is on.

## Lifecycle of the window protections

- `setActivity` runs on attach, configuration change and detach (`A/AppSecurityHandlerPlugin.kt:155-168`). Each protection
  keeps what was asked and applies it again to the new activity (`WindowProtection.kt:21-36`).
- Without an activity nothing is applied, and `isActive` is false. That answer is honest.
- Unit tests cover the new activity, older versions, Android 14 and dialogs (`WindowProtectionTest.kt`,
  `NativeWindowProtectionTest.kt`). They use simulated views. They do not prove what TalkBack or an overlay really does.
