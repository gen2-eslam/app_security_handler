# Research and comparison plan

This is a research source map, not a verified ranking. The package's own credits are in [README](../../README.md). Different projects have different scope, licensing, openness and platform assumptions. Feature presence is not detection effectiveness.

| Source | Research focus | Candidate takeaway | Verification status |
|---|---|---|---|
| [freeRASP](https://github.com/talsec/Free-RASP-Flutter) | Flutter RASP | Integration, events, reporting and remediation | Proprietary internals not established |
| [Kaisel](https://github.com/0xdhanesh/Kaisel) | iOS integrity | Evidence evaluation and test harness concepts | Further source verification required |
| [Duck Detector](https://github.com/eltavine/Duck-Detector-Refactoring) | Android diagnostics | Separate observation and evaluation | Further verification required |
| [DetectFrida](https://github.com/darvincisec/DetectFrida) | Runtime code integrity | Compatibility and regression testing | Credited inspiration; accuracy unmeasured |
| [Detect-Any](https://github.com/lotty520/Detect-Any) | System trust observations | Review additional defensive ideas | Not independently retrieved |
| [RootBeer](https://github.com/scottyab/rootbeer) | Root indicators | Coverage and false-positive comparison | Credited inspiration; no matched benchmark |
| [Rootect](https://github.com/SloMR/Rootect) | APK signing inspection | Parser compatibility | Not independently retrieved |
| [Securify](https://github.com/RabehX/Securify) | Hardware attestation | Distinct trust evidence | Credited inspiration; further verification required |
| [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) | Assessment tooling | Complementary static/dynamic testing | Not a direct SDK competitor |

## Comparison framework

| Dimension | app_security_handler 1.9.0 | Comparison focus |
|---|---|---|
| Flutter integration | Android/iOS SDK | freeRASP integration UX |
| Runtime/device integrity | Multiple local observations | RootBeer, DetectFrida, Kaisel, Duck Detector |
| Attestation | Optional Google/Apple and key proof | Verify actual scope of alternatives |
| Risk correlation | Proposed structured evaluation | Public competitor evidence models |
| User fraud and screen privacy | Optional checks/protections | freeRASP and official platform APIs |
| TLS | Configured Dart client | Actual transport coverage |
| Testing | Existing tests and device plan | MobSF and authorized lab harnesses |

For each source record version/date/license, actual documented capability, validated implementation status, prerequisites, false positives, privacy and effort. Do not copy GPL/proprietary code into MPL files without license review. Prefer original implementation and official requirements. No full external audit or matched benchmark is claimed.

## Official references

- [OWASP MASVS](https://mas.owasp.org/MASVS/) and [MASTG](https://mas.owasp.org/MASTG/).
- [Play Integrity](https://developer.android.com/google/play/integrity/overview), [verdicts](https://developer.android.com/google/play/integrity/verdicts), [standard requests](https://developer.android.com/google/play/integrity/standard).
- [Android key attestation](https://developer.android.com/privacy-and-security/security-key-attestation), [verifier](https://github.com/android/keyattestation), [APK signing](https://source.android.com/docs/security/features/apksigning), [page sizes](https://developer.android.com/guide/practices/page-sizes).
- [Apple App Attest](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server), [fraud risk](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk), [CallKit](https://developer.apple.com/documentation/callkit/cxcallobserver), [App Review](https://developer.apple.com/app-store/review/guidelines/).
- [OWASP pinning](https://cheatsheetseries.owasp.org/cheatsheets/Pinning_Cheat_Sheet.html), [Android package visibility](https://developer.android.com/training/package-visibility).
