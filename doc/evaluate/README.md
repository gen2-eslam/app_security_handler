# Security evaluation and improvement proposals

**Baseline:** [1.9.0 — 1b34bac6](https://github.com/gen2-eslam/app_security_handler/commit/1b34bac633471a2a9e9c1f949047102b7dc02c31), reviewed 2026-12-27. The documents below describe that version and were not rewritten since. What came out of them is in the next table.

This review proposes improvements to detection reliability, runtime protection, backend verification, fraud prevention, privacy and testing. It is for people who work on the package. To use the package, read the [documentation](../README.md).

## Status in 1.10.0

| ID | State | What the package has now |
|---|---|---|
| ASH-01, RISK-03 | Done | [`SecurityGate.verification`](../getting_started.md#wait-for-the-first-checks) |
| ASH-02 | Partly | `source` tells who decided. A server verdict still replaces the local result |
| ASH-03, TEST-02 | Partly | A source that fails makes a check `unknown`, see [how it works](../how_it_works.md#when-a-part-of-a-check-cannot-run) |
| ASH-04 | Partly | The [order of the rules](../malware_scan.md) is documented, and a trusted app can be bound to its certificate |
| ASH-05 | Partly | `noApkCertificate` and `noCertificate`. There are no tests with apps from Google Play |
| ASH-06 | Partly | `isBootGenuine`, `trustedAndroidBootKeys` and `acceptCustomAndroidSystem` |
| ASH-07, RISK-01, RISK-02 | Done | `signs` and the evidence of [`RiskPolicy`](../checks.md#one-decision-from-many-results) |
| ASH-08 | Partly | More tests of the pinned client, and a [guide to change a key](../certificate_pinning.md#change-a-key-without-locking-anyone-out) |
| ASH-09 | Open | Needs real iPhones |
| ASH-10 | Partly | `example/lib/benchmark.dart` measures a device. No results of real devices are published |
| ATT-03 | Done | [`proveRequest`](../server_verification.md#one-action). The server part is yours |

Everything that is not in this table is still a proposal.

## Status in 1.11.0

What changed after 1.10.0. Start with the [evaluation](execution/05-final-evaluation.md):

| File | Scope |
|---|---|
| [Findings](execution/02-security-findings.md) | What was fixed, what was reviewed and what is open |
| [Test results](execution/03-test-results.md) | Automated tests, devices, performance and CI |
| [Who has to do what](execution/04-owasp-mapping.md) | The OWASP MASVS, split between package, app, server and system |
| [Evaluation](execution/05-final-evaluation.md) | The public API, each area, and whether it is ready |

## After 1.11.0

| File | Scope |
|---|---|
| [Memory integrity](memory_integrity/03-results-and-evaluation.md) | Tests, performance, assessment. Also [threats](memory_integrity/01-audit-and-threats.md) and [design](memory_integrity/02-design-and-safety.md) |
| [Other apps, links and web views](inter_app_security/05-results-and-evaluation.md) | Tests, findings, assessment. Also the [audit](inter_app_security/01-repository-audit.md), [research](inter_app_security/02-research.md), [coverage](inter_app_security/03-coverage-matrix.md) and [OWASP](inter_app_security/04-owasp-mapping.md) |
| [How the work was split](execution/06-parallel-execution.md) | The agents and what each did |

## Reading order

| File | Scope |
|---|---|
| [01 — Baseline and findings](01-baseline-and-findings.md) | Current version, historical fixes, findings register |
| [02 — Android root and emulator](02-android-root-emulator.md) | Root, boot state, custom OS, virtualization |
| [03 — Android runtime integrity](03-android-runtime-integrity.md) | Hooks, debugger, incomplete checks, 16 KB |
| [04 — Attestation and backend](04-attestation-and-backend.md) | Google, Apple, proof freshness, signing |
| [05 — iOS runtime integrity](05-ios-runtime-integrity.md) | Jailbreak, hooks, virtual devices, distribution |
| [06 — Android fraud prevention](06-android-fraud-prevention.md) | Malware, accessibility, calls, overlays |
| [07 — iOS fraud and network](07-ios-fraud-and-network.md) | Screen privacy, CallKit, certificate pinning |
| [08 — Risk evaluation engine](08-risk-evaluation-engine.md) | Evidence model, policy, startup gate |
| [09 — Testing and benchmarks](09-testing-and-benchmarks.md) | Device matrix, measurements, release gates |
| [10 — Research and comparisons](10-research-and-comparisons.md) | Competitors, reference sources, gaps |
| [11 — Roadmap and backlog](11-roadmap-and-backlog.md) | Priorities, dependencies, acceptance criteria |
| [Repository audit](execution/01-current-repository-audit.md) | The state of 1.9.1, before the work on 1.10.0 |

## Interpretation

- P0: release/enforcement safety or critical validation; P1: important improvement; P2: exploratory/later. These are proposed priorities, not CVSS scores.
- Observed: supported by selected source files. Documented: described in project documentation. Proposed: not implemented. Needs validation: not established by real-device tests.
- No full penetration test, exhaustive source audit, device benchmark or security certification was performed. Rootect and Detect-Any could not be independently retrieved. External links are research references, not proof of a completed comparative audit.
- Consult the project's existing [checks](../checks.md), [limits](../limits.md), [device testing](../device_testing.md) and [server verification](../server_verification.md) documentation for current behavior.
