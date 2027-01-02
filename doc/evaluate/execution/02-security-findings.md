# Findings of the work on 1.11.0

Reviewed on 2 January 2027: version 1.10.0 (`34bb6c8`) and the changes that became 1.11.0.

P0: a wrong security decision or trust boundary. P1: an important gap in reliability. P2: an
improvement. P3: optional. These are priorities and not CVSS scores.

## Fixed

Each has a test. The ones marked * were first shown by a test that failed on 1.10.0. The others come
from reading the code.

| ID | Priority | Problem | Now |
|---|---|---|---|
| F-01 * | P0 | The server left out one field, and the local result for it counted as a normal one, also for `GateVerification.required` | It is a fallback with the reason `notJudged`. `decides` says what your server judges |
| F-02 * | P0 | A bad verdict on one field was forgotten when the next answer left that field out | Each field keeps its bad verdict until the server judges that field again |
| F-03 * | P1 | After `configure`, a new listener could get a result of the old configuration | It waits for the next answer |
| F-04 | P1 | `RiskPolicy` could not ask for evidence. A check that never ran changed nothing | `required`, `requiredFromServer`, `missing`, `maxAgeOf` |
| F-05 | P1 | `SecurityGate` needed a required answer only once, before the app opened | `GateVerification.continuous`, off by default |
| F-06 | P2 | A list given to `SecurityConfig` could be changed afterwards | The config keeps its own copies |
| F-07 | P2 | A device that can never answer looked like one that failed now, for `devMode` on iOS and for screenshots and recordings on old Android versions | `notSupported`, and `onUnsupported` |
| F-08 | P2 | The check of a release APK did not notice a missing native library | `tool/check_release.dart` fails |

## Reviewed without a change

Read in full: the C++ and C code, the iOS scanners, the jailbreak check, App Attest, the server code,
pinning and the reporter.

| Part | What was looked at | Result |
|---|---|---|
| C++ on Android | Sizes and bounds, reads of memory that can disappear, closing of files, JNI types | Foreign memory is read through the kernel and not through a pointer, so a missing page is an error and not a crash. No problem found |
| C and Swift on iOS | Registers of the direct calls, reading of Mach-O headers, `nil` for a list that is missing | No problem found |
| App Attest | Life of the key, late answers, backup | A late answer cannot replace a newer key. No problem found |
| Reports | Default content, limits, repeats | No details by default, at most 100 in memory, each with an ID |
| Pinning | Other hosts, redirects, proxies, expired and foreign certificates | Covered by tests already |

Reading code does not prove that it has no mistakes.

## Open

| ID | Priority | Gap | What it needs |
|---|---|---|---|
| O-01 | P1 | False alarms on real devices have not been measured | Honest phones of several makers, and iPhones from TestFlight |
| O-02 | P1 | The jailbreak checks have never run on a jailbroken device | Such a device with iOS 18 or later |
| O-03 | P1 | Magisk, Zygisk and LSPosed were tested with an older version only. KernelSU and APatch never | Rooted test devices |
| O-04 | P1 | Android 11 to 16 were not tested with the current code | Emulators or devices of these versions |
| O-05 | P2 | A bad verdict of the server ends when the app is closed | By design: put the threat into `required`, and let your server refuse |
| O-06 | P2 | Code that cannot be compared is only reported for the most important libraries | Numbers of honest devices first |
| O-07 | P3 | Names of the checks can be read in the app | The source is open, so hiding them helps little |

## Optional signals for fraud

Looked at, and nothing was added to the package. The server gets these from Google or Apple, and a value
that passes through the app can be changed there.

| Signal | Where it belongs |
|---|---|
| App access risk, Play Protect | In the Play Integrity payload, on your server. [How to read them](../../server_verification.md#apps-that-can-see-or-control-the-screen) |
| Recent device activity | The same payload. It shows one device that asks very often |
| App Attest's fraud metric | Your server asks Apple with the receipt of the attestation |
| Reputation of accounts, addresses and devices | Only your server knows more than one user |
