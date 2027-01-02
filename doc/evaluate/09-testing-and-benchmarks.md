# Real-device testing and benchmarks

Extend the existing [device testing plan](../device_testing.md). This is a proposed test plan; no device tests or benchmarks were run for the evaluation.

| Environment | Purpose | Priority |
|---|---|---|
| Pixel, Samsung, Xiaomi stock | OEM variance and false positives | P0 |
| Android 11/12, recent supported releases including 16/17 where available | OS coverage | P0 |
| 4 KB and 16 KB Android | Native compatibility | P0 |
| Google Play signed/internal test release | Signing and integrity | P0 |
| Non-GMS/alternative distribution | Availability and fallback | P1 |
| Custom OS and supported virtual environments | Legitimate nonstandard classification | P1 |
| Authorized Magisk/KernelSU lab | Root validation | P1 |
| Stock physical iPhones, two OS versions | iOS integrity and privacy | P0 |
| TestFlight and monitor-only App Store | Distribution and signing | P0 |
| Authorized rootless jailbreak/TrollStore lab | iOS validation | P0 for relevant enforcement claims |
| Apple Silicon Mac if supported | Compatibility | P2 |

Use dedicated test devices; test clean devices first.

## Scenarios

- Cold/warm startup, repeated launch, background/foreground, long sessions, reboot, OS updates.
- Release builds with/without SDKs, test mode and production configuration.
- Missing/partial observations, denied permissions, unsupported OS, offline, quotas, timeouts, late verdicts.
- Signing rotation, split APKs, signature variants and TLS rotation.
- Calls, VPNs, accessibility, keyboards, work profiles, overlays, recording, multiple windows/displays.
- Concurrent/repeated checks, lifecycle transitions, cached and fresh server decisions.
- Valid/invalid/stale/replayed/mismatched-action backend contract cases.

## Metrics

| Metric | Definition |
|---|---|
| False-positive rate | Detected clean cases / all labeled clean cases |
| Detection rate | Detected compromised cases / all labeled compromised cases |
| Unknown rate | Unknown / all cases, by reason |
| Coverage | Completed applicable observations / expected applicable observations |
| Latency | Cold/warm p50/p95/p99 |
| Resource consumption | CPU, peak memory, battery and startup overhead |
| Stability | Crashes, hangs, timeouts and unexpected locks |

Report sample sizes, ground truth, configuration, OS/device/channel, SDKs, and confidence intervals when appropriate. Do not omit unknowns without explaining denominator changes. Separate local and backend measurements.

## Release gates

TEST-01 (P0): no unexplained critical false positives on agreed clean matrix before hard blocks. TEST-02 (P0): incomplete-check and startup regression tests. TEST-03 (P1): reproducible published baseline, no invented results. TEST-04 (P1): agreed and measured performance budgets. TEST-05 (P1): monitor-only rollout, recovery and rollback guidance. Explicitly document untested environments.

References: [OWASP MASTG](https://mas.owasp.org/MASTG/), [Android page sizes](https://developer.android.com/guide/practices/page-sizes), [limits](../limits.md).
