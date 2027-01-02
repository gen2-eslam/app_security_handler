# 5. Results and evaluation

State on 2 January 2027, after 1.11.0. The [audit](01-repository-audit.md) describes the state before.

## What came out of the audit

| Problem there | Now |
|---|---|
| 1. `http` can be missed | Documented. The [audit command](../../application_security_audit.md) reads the file |
| 2. Permissions that nobody defines | `undefinedPermission:`, `normalPermission:`, `exportedPath:` |
| 3. Windows beside the touch | Documented. Android 11 stays open |
| 4. Services that call themselves tools | Comments and documents corrected |
| 5. TalkBack and `SensitivePage` on Android 11 to 13 | Documented. The default was not changed, because it would weaken the protection |
| 6. Backup to a new phone | `doc/checks.md` and the audit command name `dataExtractionRules` |
| 7. Flutter opens a page from the extra `route` | **Confirmed on an emulator.** Two ways to stop it are documented and tested |
| 8, 9. Links and URL schemes | `DeepLinkPolicy`, the audit command |
| 10. Old OWASP groups | Corrected |

## Tests

| Suite | Result |
|---|---|
| [Security testing lab](../../security_testing_lab.md), Android 17 emulator, release build | 65 of 65 scenarios passed, after a correction |
| Dart | 608 passed, 0 failed |
| Android unit tests | 181 passed, 0 failed |
| iOS `RunnerTests`, Simulator | 77 passed, 0 failed |
| The audit command on the example | Exit code 0, with one finding that is accepted with a reason |

**Not run:** real devices, Android 11 to 16, a real Play Integrity answer with app access risk, an app with
another key, the lab in debug and profile mode, and the examples for `webview_flutter`, `flutter_inappwebview`,
`app_links` and `go_router`, which were only written against their source.

## Found by the lab and the two reviews

All are corrected, before any release.

| Priority | Problem | Found by |
|---|---|---|
| P0 | `CallerPolicy.check()` allowed every app on the main thread, in `onBind` and in a `Messenger` | The lab. The unit tests used a fake Android and passed |
| P1 | `contentOfOtherApps()` accepted the app's own provider if its name was encoded with `%` | Security review |
| P2 | The audit command exited with 0 although a value or a file could not be read | Security review |
| P2 | New callbacks after a second `initialize` did not hear of a known access risk | Quality review |
| P3 | A damaged access risk hid the rest of a server's verdict | Security review |
| P3 | `IntentPolicy.forward` said that it gives no access to files. With `ACTION_SEND`, Android adds it | Both the lab and the review |

Left as it is: an old build is only a note of the audit command. iOS and Android do not limit how many
rejections they send while Dart listens.

## By category

| Category | Before | Now | Evidence | Remaining gaps |
|---|---|---|---|---|
| Runtime security | 29 checks | 30 checks | Unit tests, emulator | Real phones |
| Memory integrity | Part of `hooks` | [Own evaluation](../memory_integrity/03-results-and-evaluation.md) | See there | See there |
| Inter-app security | None | Policies for links, pages, intents and callers | Lab | Your app has to call them |
| IPC | None | `IntentPolicy`, `CallerPolicy`, `InternalReceiver` | Lab | Android 11 to 16, shared UIDs |
| Deep links | None | `DeepLinkPolicy` | Dart tests, lab | Who sent a link stays unknown |
| Web views | None | `WebViewPolicy`, `WebMessageSenders` | Dart tests, XCTest | No test in a real web view |
| Exported components | `exported:` | Also paths and permissions, and the audit command | Lab with a real manifest | What a component does with a request |
| Providers | Only if open | `UriRule`, and an example for files | Lab | Your own code |
| Permissions | None | Checked in both places | Lab, Dart tests | Permissions of other apps |
| Storage | `backup`, `fileSharing` | Backup rules, FileProvider, open folders, App Groups | Dart tests | What the app writes |
| Fraud prevention | Overlays, accessibility, calls | Also access risk from the server | Unit tests | Real attacks were not tried |
| App access risk | Guide only | Typed, with callbacks | Made-up answers | **Blocked:** needs a Play account and a server |
| iOS | Few settings | More settings, sender of messages, a guide | XCTest | Real iPhones |
| Server | Verdicts | Also signals that decide nothing | Dart tests | A real server |
| Use by developers | Callbacks | The same style for the new parts | Examples compile | – |
| Automated tests | 428 in the three suites | 866 | Above | – |
| Dynamic tests | By hand | The lab | 65 scenarios | One Android version |
| False positives | – | A rejected request is no threat and locks nothing | Tests | Not measured with users |
| Documentation | – | A page for each part, with limits | Links checked | – |

## Assessment

Opinions after reading and testing. **They are not rates of detected attacks.**

| | Value | Why not more |
|---|---|---|
| Implementation | 95% | Access risk needs a real account to be finished |
| Architecture | 8 of 10 | Three places have rules for addresses: Dart, Kotlin and the audit |
| Security design | 8 of 10 | The app can forget to call a policy |
| Use by developers | 8 of 10 | Intents and callers need own native code |
| Android verification | 6 of 10 | One version, and only an emulator |
| iOS verification | 4 of 10 | Only the Simulator |
| Production | 6 of 10 | Policies are ready. What only detects has to report first |

The rules: 4 is unit tests and a Simulator. 6 adds the real system in an emulator. 8 adds real phones of
several makers and versions. 10 adds numbers from users and a review by an outside company. For design, 10
is no known weakness, and each named one costs 1 or 2.
