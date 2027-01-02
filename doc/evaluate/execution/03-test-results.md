# Test results

All on 2 January 2027, on one Mac, with the code of 1.11.0 before its release.
Only made-up data was used. No hooking tool, bypass or attack was run.

## Automated

| Suite | Command | Result |
|---|---|---|
| Dart | `flutter test` | 225 passed, 0 failed |
| Analyzer | `flutter analyze` | No issues |
| Android unit tests | `./gradlew :app_security_handler:testDebugUnitTest --rerun` | 145 passed, 0 failed |
| iOS `RunnerTests`, iOS 26.5 Simulator | `xcodebuild test` | 58 passed, 0 failed |
| Integration, iOS 26.5 Simulator, debug | `flutter test integration_test` | 4 passed, 0 failed |
| Integration, Android 17 emulator, debug | `flutter test integration_test` | 4 passed, 0 failed |
| Release build for Android, all processors | `flutter build apk --release` | Built. The library is there for three processors and exports only `JNI_OnLoad` |
| Release build for iOS, without a signature | `flutter build ios --release --no-codesign` | Built. It was not run |
| Public API against 1.10.0 | `dart_apitool diff` | No breaking changes |
| Secrets in all commits | `gitleaks git` | None, except three keys made for tests, which are listed in `.gitleaksignore` |
| Known problems in Dart dependencies | `osv-scanner` | None. It does not see the indirect dependencies of Android |

Run with the real native code, each check gave an answer, without a crash, an error or a timeout.

## On devices

| Case | Device | Build | Expected | Actual | Result |
|---|---|---|---|---|---|
| Clean app | Android 17 (API 37) emulator, arm64 | Release | `root`, `hooks`, `debugger` not detected | Not detected | Pass |
| Known state | The same | Release | `emulator`, `adb`, `passcodeNotSet`, `unofficialStore` detected | Detected | Pass |
| Clean app | iOS 26.5 Simulator | Debug | `hooks` not detected, `emulator` detected | As expected. `root` is `unknown` in every Simulator | Pass |
| `initialize` and the callbacks agree | Both | Debug | One result for each threat, no error | As expected | Pass |
| APK without the native library | Made from the release APK | – | The release check fails | It names the library and the processor | Pass |
| APK with another package name | The same | – | The release check fails | It names the package | Pass |
| Single signs of root | Android 17 `userdebug` emulator | Release of 1.10.0 | Each sign is a new detail | [As expected](../../device_testing.md#a-confirmed-result-android-17-emulator--single-signs-of-root) | Pass, not repeated since. The Android code has not changed |
| Magisk, Zygisk and LSPosed | Android 14 emulator | An older version | `root` and `hooks` detected | [As expected](../../device_testing.md#a-confirmed-result-android-14-emulator--magisk--zygisk) | Not repeated |
| Real Android phones and iPhones | – | – | – | – | **Blocked:** no device |
| Jailbroken iPhone | – | – | – | – | **Blocked:** no device |
| KernelSU, APatch | – | – | – | – | **Blocked:** no device |
| `check_release.dart` with a release key | – | – | – | – | **Blocked:** needs the owner's key. Tried with a debug key, which it refuses |
| Play Integrity and App Attest with a real server | – | – | – | – | **Blocked:** needs accounts and a store release. Tested with a made-up server |

## Performance

Release build on the Android 17 emulator. An emulator on a fast Mac says little about a phone, so measure
yours with `example/lib/benchmark.dart`.

| What | First | Median | Highest or p95 |
|---|---|---|---|
| `initialize` returns | 1.0 ms | 0.3 ms | 2.4 ms |
| All first checks have answered, default threats | 533 ms | 83 ms | 149 ms |
| `hooks`, the slowest check | 47 ms | 49 ms | 64 ms |
| `bootloader` | 20 ms | 20 ms | 24 ms |
| `trafficInterception` | 16 ms | 13 ms | 21 ms |
| `secureHardwareMissing` | 11 ms | 12 ms | 13 ms |
| `emulator` | 10 ms | 7 ms | 12 ms |
| Every other check | Up to 3.5 ms | Up to 1.6 ms | Up to 4.8 ms |

Ten runs of `initialize` after the first, and 20 of each check. The checks run outside of the main
thread. In debug builds, `initialize` returned after 90 ms on Android and 19 ms on iOS, and the first
checks took 1.9 s and 0.4 s.

Not measured: battery, memory, frames that were dropped, and iOS in release.

## CI

`.github/workflows/ci.yml` runs the format, the analyzer, all unit tests, both release builds, the
comparison of the public API, the search for secrets and the check of the dependencies. It publishes
nothing and has no credentials. **It has not run on GitHub yet.** Most of its commands were run by hand
on this Mac.
