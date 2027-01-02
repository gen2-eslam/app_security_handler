# Baseline and findings

> Written for 1.9.0. See the [current state](README.md#status-in-1100).

Reviewed: [1.9.0 / 1b34bac6](https://github.com/gen2-eslam/app_security_handler/tree/1b34bac633471a2a9e9c1f949047102b7dc02c31). Android 11+, iOS 18+, Dart/Kotlin/Swift/C/C++, MPL-2.0. See [CHANGELOG](../../CHANGELOG.md).

## Historical findings already addressed

| Earlier finding | Baseline status | Remaining verification |
|---|---|---|
| APK signature v3.2 | Added in 1.8.0 | Play-distributed signed builds, rotation and fixtures |
| 16 KB compatibility false alarm | Targeted function-table fix in 1.8.0 | Physical 16 KB devices with third-party SDKs |
| Missing mount data returned clean | Unknown/noMounts in 1.8.0 | Missing/empty/partial data tests |
| Redirected audio calls | Added in 1.8.0 | Bluetooth, VoIP and call routing |
| Device/bootloader conflation | Partially addressed in 1.8.0 | Separate evidence and verdict dimensions |
| Root module mount evidence | Added in 1.9.0 | Stock/rooted lab devices |
| Goldfish sensor evidence | Added in 1.9.0 | Real and virtual environments |
| Memory-loaded library evidence | Added in 1.9.0 | Legitimate SDK false positives |
| Per-thread debugger checks | Added in 1.9.0 | Transient system activity and latency |
| Additional iOS jailbreak libraries | Added in 1.9.0 | Physical iOS and legitimate SDKs |

These are changelog and selected source findings, not independently certified fixes.

## Findings register

| ID | Finding / proposal | Status | Priority |
|---|---|---|---|
| ASH-01 | Optional initial verification state for sensitive UI | Observed intentional current default | P0 |
| ASH-02 | Preserve local and server evidence independently | Observed replacement semantics | P1 |
| ASH-03 | Distinguish incomplete cross-layer comparisons from matches | Observed | P1 |
| ASH-04 | Separate installer trust from capability assessment | Observed configured rule behavior | P1 |
| ASH-05 | Report independent APK verification coverage | Observed; needs tests | P1 |
| ASH-06 | Separate device integrity, boot state, root and virtualization | Observed partial overlap | P1 |
| ASH-07 | Stable machine-readable evidence identifiers | Documented unstable details strings | P1 |
| ASH-08 | Explicit network coverage and pin rotation tests | Documented | P1 |
| ASH-09 | Physical iOS validation of sensitive detectors | Documented gap | P0 |
| ASH-10 | Publish reproducible detection/performance benchmarks | Proposed | P1 |

Use the topical documents for acceptance criteria. These are defensive hardening observations, not confirmed exploit reports. No production-readiness claim follows from this review.
