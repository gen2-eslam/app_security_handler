# Current repository audit

Taken on 2026-12-28, before any source change of this work.

| Item | State |
|---|---|
| Branch | `main` at `bc09cbe`, equal to `origin/main` |
| Working tree | Clean, except for the untracked `doc/evaluate/` |
| Staged changes, stashes | None |
| Package version | 1.9.1. The evaluation was written for 1.9.0 (`1b34bac`) |
| Requirements | Dart 3.13.5+, Android API 30+, iOS 18+ |
| Dependencies | `crypto`, and Google's Play Integrity library on Android |
| License | MPL-2.0 |
| Evaluation documents | All 12 are there and were read |

## Structure

| Part | Where | What it does |
|---|---|---|
| Public API | `lib/src/app_security_handler.dart`, `security_config.dart`, `security_threat.dart` | One handler, one config, one enum with three states |
| Repeats and streams | `status_monitor.dart`, `current_status_monitor.dart`, `threat_checker.dart` | Runs checks, repeats them, drops late answers |
| Server | `server_verification.dart`, `server_verifier.dart` | Challenge, proof, verdict, fallback |
| Gate and reports | `security_gate.dart`, `security_reporter.dart` | Hides the app, sends results |
| Channel | `platform/method_channel_security.dart` | One method channel and four event channels |
| Android | `android/src/main/kotlin`, `android/src/main/cpp/native_probe.cpp` | Detectors in Kotlin, direct system calls in C++ |
| iOS | `ios/app_security_handler/Sources` | Detectors in Swift, direct system calls in C |

## Baseline tests

All run on this Mac on `bc09cbe`.

| Suite | Result |
|---|---|
| `flutter analyze` | No issues |
| `flutter test` | 116 passed |
| Android unit tests | 130 passed, 0 failed |
| iOS `RunnerTests`, in the Simulator | Succeeded |

## Where the evaluation is behind the source

1.9.1 came after the evaluation. These points were already fixed:

| Evaluation | What 1.9.1 does |
|---|---|
| Missing data answered as clean | `noMounts` on iOS and `noApkCertificate` on Android are `unknown` |
| Timeouts | A check that never answers is `unknown` with `timeout` after 30 seconds |
| Failed checks | An `Error` in a native check is `unknown`, and does not close the app |
| Device and bootloader conflated | `isBootGenuine` decides `bootloader` alone, since 1.8.0 |
| App Attest key lifecycle | `isAppAttestKeySaved` keeps a key that the server knows |
