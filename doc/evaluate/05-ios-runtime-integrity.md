# iOS jailbreak, runtime integrity and debugger

## Baseline

Swift/native C checks include jailbreak and sandbox observations, loaded-library and code integrity, debugger, signature and simulator/virtual-device classification. Project limits acknowledge incomplete physical jailbreak/TrollStore validation and possible SDK false positives. Simulators do not substitute for signed physical-device builds.

| ID | Proposal | Priority | Effort |
|---|---|---|---|
| IOS-01 / ASH-09 | Validate stock physical iPhones and signed release distribution | P0 | M |
| IOS-02 | Authorized rootless jailbreak and TrollStore lab validation | P0 | L |
| IOS-03 | Classify runtime evidence by confidence and completeness | P1 | M |
| IOS-04 | Review code signature and distribution semantics with App Attest | P1 | L |
| IOS-05 | Apple Silicon Mac compatibility where supported | P2 | M |
| IOS-06 | Study virtual iPhone evidence without hard-blocking untested hints | P2 | L |
| IOS-07 | App Store policy and undocumented protection review | P0 | M |

## Requirements and acceptance

Validate stock devices before compromised test devices. Compare signed release, TestFlight and monitor-only App Store results. Record OS, SDK mix, signing/distribution and evidence category. Keep jailbreak, debugger, signature and virtualization distinct. Preserve uncertain virtualization observations until validated. Test legitimate SDKs and supported Mac behavior. Keep undocumented protection features optional and review platform policy.

Acceptance: no unexplained critical flags on the agreed stock matrix, repeatable authorized lab evidence, explicit uncertainty and platform scope, and signed-release/policy validation before hard enforcement.

References: [Kaisel](https://github.com/0xdhanesh/Kaisel), [Apple App Attest](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server), [App Review](https://developer.apple.com/app-store/review/guidelines/), [device test plan](../device_testing.md).
