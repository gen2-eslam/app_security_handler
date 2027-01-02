# Android root, bootloader and virtualization

## Baseline

RootDetector, EmulatorDetector, GraphicsProbe, NativeProbe and BootloaderDetector provide multiple local device signals. Version 1.9.0 adds module mount and sensor evidence; 1.8.0 improves missing-mount semantics. See [limits](../limits.md) and [how it works](../how_it_works.md).

| ID | Proposal | Priority | Effort | Risk of false alarms |
|---|---|---|---|---|
| AND-01 / ASH-06 | Model root, boot state, OS authenticity and virtualization separately | P1 | M | Custom OS may be legitimate |
| AND-02 | Track incomplete probe coverage and reason codes | P1 | M | Restricted access is not compromise |
| AND-03 | Distinguish supported virtual environments from unsupported ones | P1 | M | Play Games on PC, Chromebooks, testers |
| AND-04 | Maintain reviewed root indicators | P2 | S–M | Names and build labels are weak signals |
| AND-05 | Evaluate additional SELinux observations experimentally within platform constraints | P2 | L | OEM/OS policy variance |
| AND-06 | Separate custom OS from verified boot risk | P1 | M | Legitimate GrapheneOS users |

## Requirements

A device failing Play Integrity is not necessarily rooted or virtual. Preserve provider verdicts independently; distinguish custom OS, bootloader and local root evidence. Support legitimate virtualization according to product policy. Denied/unsupported probes are unknown or partial, not clean or automatically compromised. Keep additional SELinux work experimental and opt-in; do not require privileged access for ordinary applications. Budget native checks and maintain non-GMS fallback semantics.

## Acceptance criteria

- Independent classifications and evidence semantics have regression tests.
- Include Pixel, Samsung, Xiaomi, non-GMS, custom OS and supported virtual environments.
- Historical mount and sensor cases are covered; weak indicators alone do not automatically block legitimate users.
- New probes remain opt-in until reliability, latency and unknown rates are measured.

References: [Play Integrity verdicts](https://developer.android.com/google/play/integrity/verdicts), [Android key attestation](https://developer.android.com/privacy-and-security/security-key-attestation), [RootBeer](https://github.com/scottyab/rootbeer).
