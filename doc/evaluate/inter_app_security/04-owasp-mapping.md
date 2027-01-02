# 4. OWASP mapping

**Using this package does not make an app compliant with MASVS.** It helps with some controls. The app, its build and
its server have to meet and test the rest.

The MASVS pages and the lists of MASWE and MASTG on [mas.owasp.org](https://mas.owasp.org/) were read on
2027-01-02. MASWE-0018 and the tests 0340, 0371, 0381 and 0403 were opened; the other ids were checked only by number
and title in the lists. Most tests below 0200 are deprecated, so only newer ones are named. This extends
`doc/evaluate/execution/04-owasp-mapping.md`.

Who: **P** package, **A** app, **N** native integration in the app, **S** backend, **B** build configuration,
**OS** operating system. The first one has the main part.

## PLATFORM

| Control | Weakness | Tests | Who | What the package can give |
| --- | --- | --- | --- | --- |
| PLATFORM-1, AUTH-1, STORAGE-2 | MASWE-0018 Components without authentication or authorization | Android 0355-0357, 0364-0366 | B, N, A | `insecureSettings` lists open components. It cannot judge what they do. |
| PLATFORM-1 | MASWE-0029 Insecure deep links | Android 0393, 0394; iOS 0370, 0371, 0395 | A, B, S | Only with explicit integration. iOS names the sender only for apps of the same team. |
| PLATFORM-1 | MASWE-0030 Clipboard | iOS 0276-0280 | P, A | `copySensitive` for own copies. |
| PLATFORM-1 | MASWE-0031 App extensions (iOS) | iOS 0389 | P, OS | Refuses keyboards of other makers. |
| PLATFORM-1 | MASWE-0032 Insecure intents (Android) | Android 0372, 0374, 0375, 0381 | N, OS | Only with explicit integration in native code. |
| PLATFORM-2 | MASWE-0033 Native functions exposed in WebViews | Android 0334; iOS 0376, 0377, 0379 | A, N | Only if each message is checked. |
| PLATFORM-2 | MASWE-0034 Access to local resources | Android 0250-0253; iOS 0333, 0335, 0336 | N, A | Nothing before this work. |
| PLATFORM-2 | MASWE-0035 Untrusted content in WebViews | Android 0398, 0400; iOS 0332 | A | Only if each navigation is checked. |
| PLATFORM-2, RESILIENCE-4 | MASWE-0063 Debugging left on | Android 0226, 0227; iOS 0261 | B, P | `debugger` and the release check see a debuggable app, not a WebView that can be inspected. |
| PLATFORM-3 | MASWE-0037 Notifications | Android 0315 | A | Nothing. |
| PLATFORM-3 | MASWE-0038 Screenshots and recordings | Android 0289, 0291-0294; iOS 0290 | P, OS | Blocks on Android, covers on iOS. |
| PLATFORM-3 | MASWE-0039 Overlays | Android 0340 | P, OS | Two protections. Partly covered windows are open on Android 11. |
| PLATFORM-3 | MASWE-0040 Accessibility services | Android 0403, 0404 | P, OS | Detects and hides, with the limits in [the audit](01-repository-audit.md). |
| PLATFORM-3 | MASWE-0036 Sensitive data on screen | – | A | Nothing. |

## STORAGE

| Control | Weakness | Tests | Who | What the package can give |
| --- | --- | --- | --- | --- |
| STORAGE-1 | MASWE-0001 Unencrypted in private storage | Android 0207, 0287; iOS 0299-0302 | A | Nothing: it does not store the app's data. |
| STORAGE-1, -2 | MASWE-0002 Unencrypted outside private storage | Android 0200-0202; iOS 0303 | A, B | `fileSharing` on iOS. |
| STORAGE-1 | MASWE-0003 Keys outside the keystore | – | A, N | `secureHardwareMissing` says what the device offers. |
| STORAGE-2 | MASWE-0005 Logs | – | A, P | The package must not log input of requests. |
| STORAGE-2 | MASWE-0006 Backup | Android 0216, 0262; iOS 0215, 0298 | B, A | `backup` on Android, without the rules for device transfer. |

## CODE

| Control | Weakness | Tests | Who | What the package can give |
| --- | --- | --- | --- | --- |
| CODE-1 | MASWE-0041 Recent platform, 0042 Target version | – | B | `outdatedSystem`. |
| CODE-2 | MASWE-0043 Enforced updating | – | S, A | Nothing. |
| CODE-3 | MASWE-0044 Known vulnerabilities, 0048 Malicious code | – | B | Nothing. |
| CODE-4 | MASWE-0050 Untrusted data | Android 0337, 0339; iOS 0386 | A, N | Policies check form, not meaning. |
| CODE-4 | MASWE-0049 Dynamic code loading | – | A, P | `hooks` and memory integrity see some of it. |

## NETWORK and AUTH

| Control | Weakness | Tests | Who | What the package can give |
| --- | --- | --- | --- | --- |
| NETWORK-1 | MASWE-0026 Not encrypted | Android 0233, 0235; iOS 0321, 0322 | B, A | `http`, with a known gap on Android. Dart sockets do not follow these settings (MASTG 0237). |
| NETWORK-1 | MASWE-0027 Certificate validation | Android 0284; iOS 0396 | A | Nothing for a WebView. |
| NETWORK-2 | MASWE-0028 Pinning | iOS 0385 | A, B | Guidance. |
| AUTH-2 | MASWE-0020 to 0022 Local authentication | Android 0326-0328; iOS 0266-0271 | A, N | `biometricsChanged`. |
| AUTH-3 | MASWE-0023 Step-up | – | S, A | `RiskPolicy` can ask for it; the server has to enforce it. A link must never skip it. |
| AUTH-3 | MASWE-0024 Session end | – | S, A | Nothing. |

## RESILIENCE

| Control | Weakness | Tests | Who | What the package can give |
| --- | --- | --- | --- | --- |
| RESILIENCE-1 | MASWE-0051 Root, 0052 Virtualization, 0053 Emulator, 0054 Device attestation | – | P, S | The checks. The server has to verify attestation. |
| RESILIENCE-2 | MASWE-0055 Malware, 0056 App attestation, 0057 Resources, 0058 Code at run time | Android 0338; iOS 0387 | P, S | `scanForMalware`, Play Integrity, App Attest, `appIntegrity`, memory integrity. App access risk belongs here and needs the server. |
| RESILIENCE-3 | MASWE-0059 to 0062 | Android 0288; iOS 0219 | B, A | `obfuscationIssues`. |
| RESILIENCE-4 | MASWE-0063 to 0065 | Android 0352, 0353; iOS 0401, 0402 | P, B | `debugger`, `hooks`. |

RESILIENCE comes on top of the other groups. It does not replace them: an open component stays open on a clean device.
