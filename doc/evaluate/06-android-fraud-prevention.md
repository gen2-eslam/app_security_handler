# Android user threats and fraud prevention

## Baseline

Malware rules, accessibility/keyboard, overlay and screen-control protections, screen recording, calls, VPN/proxy/Wi-Fi, location, automation and multi-instance observations are present. 1.8.0 adds redirected call modes and separates obscured-touch from screen-control blocking.

| ID | Proposal | Priority | Effort |
|---|---|---|---|
| FR-01 / ASH-04 | Separate installer trust from capability assessment; explicit rule precedence | P1 | M |
| FR-02 | Combine relevant capability observations and active context | P1 | M |
| FR-03 | Optional app access risk and Play Protect | P1 | L |
| FR-04 | Overlay, recording, screen-control and window/lifecycle tests | P1 | M |
| FR-05 | Contextual call risk during sensitive operations | P1 | M |
| FR-06 | Legitimate accessibility, keyboard, VPN, automation and profiles | P1 | M |
| FR-07 | Research signed versioned rule updates and rollback controls | P2 | L |
| FR-08 | Data minimization and package visibility review | P1 | M |

## Malware policy

Current configurable rules include blocked packages/hashes, allowlists, trusted installers, permissions and grouped capabilities. Some capability evaluation is intentionally skipped under configured trusted-installer rules. Review suitability for the host app. Installer provenance is not a malware verdict. Preserve independent capability evidence and explicit rule precedence. Known malicious identity or corroborated active risk may justify stronger action than a requested permission or unknown installer.

Rules need documented origin, version, expiry, review and false-positive feedback. Authenticate any remote updates and guard against rollback. Avoid collecting entire installed-app inventories by default.

## Other user risks

Calls are contextual risk, not proof of scams; test cellular, VoIP, Bluetooth and redirect cases. Accessibility and keyboards require legitimate assistive-use support and accessible remediation. Validate overlays and recording across native/Flutter windows. VPN/proxy/open Wi-Fi are context signals; transport security remains essential. Location, time, automation and multiple profiles require contextual evaluation, not automatic blocks. Provider risk fields can be missing and must not be interpreted as safe.

## Acceptance criteria

Test rule precedence and trusted/untrusted source cases, legitimate accessibility, partial package visibility, call/VPN contexts and window lifecycle. Document data collection, user remediation and Google Play policy constraints.

References: [package visibility](https://developer.android.com/training/package-visibility), [Play Integrity verdicts](https://developer.android.com/google/play/integrity/verdicts), [malware guide](../malware_scan.md), [screen protection](../screen_protection.md).
