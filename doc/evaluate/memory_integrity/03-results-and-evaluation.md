# Results and evaluation

State on 2 January 2027, after 1.11.0. Only made-up data and test builds were used.

## Tests

| Suite | Result |
|---|---|
| Lists of made-up memory, on the computer, with ASan and UBSan | 72,912 checks passed |
| The native code alone on an Android 17 emulator: writable code, writable table, hidden library, changed import | All steps passed |
| Android unit tests, all of the package | 181 passed, 0 failed |
| iOS `RunnerTests` in the Simulator, all of the package | 77 passed, 0 failed |
| The same with ASan and UBSan, before the last small changes | No memory error. 74 passed. 3 memory tests fail, because ASan replaces `sysctl`, and the check notices it |
| Dart, all of the package | 608 passed, 0 failed |
| A clean release app on the Android 17 emulator | `memoryTampering` and `hooks` not detected |

**Not run:** real phones, a jailbroken iPhone, Android 11 to 16, a device with pages of 16 KB, a processor
that translates ARM code, a release build on iOS, and a real hooking tool against this version.

## Performance

Release build, Android 17 emulator. 1.11.0 and this version were measured in turns, twice each. First
value, median and p95 of 20 runs, in milliseconds. An emulator on a fast Mac says little about a phone.

| Check | 1.11.0, run 1 | 1.11.0, run 2 | Now, run 1 | Now, run 2 |
|---|---|---|---|---|
| `hooks` | 63 / 46 / 101 | 41 / 43 / 51 | 58 / 54 / 67 | 53 / 55 / 58 |
| `memoryTampering` | – | – | 45 / 52 / 131 | 44 / 52 / 59 |
| Both together | – | – | 53 | 54 |

| Start, default checks | 1.11.0 | Now |
|---|---|---|
| First checks done, first time | 712 and 515 | 599 and 547 |
| The same, median of 10 more | 76 and 74 | 78 and 79 |

- **`hooks` is about 10 ms slower** in the median. It also looks at the new places. It runs outside of the
  main thread.
- `memoryTampering` is off by default. With `hooks` it costs almost nothing more, because they share a scan.
- Use of memory and battery was not measured.

## By category

| Category | Before | Now | Evidence | Remaining gaps |
|---|---|---|---|---|
| Android memory integrity | Part of `hooks` | Own check with typed findings | Unit, host, device program | Real phones, Android 11 to 16 |
| iOS memory integrity | Part of `hooks` | The same | XCTest | Real iPhones, a release build |
| Executable code | Compared with the file, or asked from the kernel | Also code that can be written to | Device program, XCTest | The last part of a page on Android |
| Function references | Tables and Java methods | Also the functions this package needs | Device program, XCTest | Only simple changes of the package itself |
| Memory mapping | Code without a file | Also writable code and lost protection | 20,000 damaged lists | Code whose file was removed is not named as hidden |
| Libraries | iOS only | Hidden ones on Android too | Device program | Off on processors that translate |
| The package itself | No | `import:`, `method:` | Device program | Who controls the process can still change it |
| Safety of the native code | Reads through the kernel | One endless loop closed | ASan, UBSan | iOS: a library that goes away during a scan |
| Flutter | – | `checkMemoryIntegrity`, `onMemoryTamperingDetected` | Dart tests | – |
| Callbacks | `onHookDetected` | One more, for the new threat | Dart tests | – |
| Risk | – | A change that both checks see counts once | Dart tests | The example policies are not tuned |
| False alarms | – | Weak signs alone are never a detection | Clean emulator and Simulator | **Not measured on real phones** |
| Performance | Measured | Measured in turns | Above | Phones, battery, memory |
| Automated tests | Good | Good | Above | – |
| Real devices | None | None | – | All |
| Documentation | – | [Guide](../../memory_integrity.md), limits | Links checked | – |
| Production | Report only | Report only, or ask for a second step | – | Numbers of honest phones |

## Assessment

Opinions after reading and testing. **They are not rates of detected attacks**, which nobody has measured.

| | Value | Rule |
|---|---|---|
| Implementation | 95% | The share of the planned parts that exist and have a test. Missing: a protected value in Dart, left out [on purpose](02-design-and-safety.md#protectedvalue-was-not-built) |
| Design | 8 of 10 | 10: no known weakness by design. Minus 1: the check runs in the process that it judges. Minus 1: gaps in the table above |
| Verification and production | 5 of 10 | 5: automated tests and one emulator or Simulator for each platform. 7: real phones of several makers. 9: also numbers from users, and rooted and jailbroken phones |

## Lists

- **Found and fixed:** a folder entry of size 0 would have been read for ever. Writable code was missed if its
  file had been removed.
- **Not supported:** reading of memory, changed data, Dart objects.
- **Slower:** `hooks`, by about 10 ms.
- **Compatibility:** `SecurityThreat` has a new value, so a `switch` without a default needs it.
- **Blockers for a release:** none for reporting. To lock users out with it: real phones first.
