# Attestation, application integrity and backend verification

## Baseline

Optional Play Integrity, App Attest, Android hardware key attestation, challenges, revoked-key checks, APK certificate inspection, server verdicts and local fallback are present. See [server verification](../server_verification.md). The package does not supply a complete deployed verification backend.

| ID | Proposal | Priority | Effort |
|---|---|---|---|
| ATT-01 / ASH-02 | Preserve local and server evidence with distinct trust levels | P1 | M |
| ATT-02 / ASH-06 | Represent platform verdict dimensions independently | P1 | M |
| ATT-03 | Bind fresh proofs to authenticated session and protected request context | P1 | L |
| ATT-04 | Action-specific freshness, cache, timeout and offline handling | P1 | M |
| ATT-05 | Optional Google fraud/environment signals | P1 | L |
| ATT-06 | App Attest lifecycle and validation guidance | P1 | M |
| ATT-07 / ASH-05 | Explicit APK verification coverage and rotation tests | P1 | M |
| ATT-08 | Reference backend contract and integration tests | P2 | L |

## Google verdict dimensions

| Signal | Proposal |
|---|---|
| App recognition | Retain exact provider semantics |
| Device recognition | Preserve BASIC, DEVICE, STRONG and applicable virtual integrity separately |
| Account licensing | Distinguish license status from install provenance |
| App access risk | Documented in 1.9.0; consider optional separate structured evidence |
| Play Protect | Consider optional distinct signal |
| Recent device activity | Consider optional abuse signal |
| Device recall | Research eligibility, privacy and retention before adoption |
| Remediation dialogs | Study supported remediation and cancellation flows |

Missing/unevaluated fields are explicit. Confirm provider availability, quotas and enrollment before implementation. Keep non-GMS and alternative distribution policies distinct.

## Backend trust and freshness

Use unpredictable, short-lived, single-use server challenges bound to session, action and relevant request context. Verify proof, app identity, freshness, replay protections and authorization for the actual sensitive request on the backend. Use maintained attestation verification libraries and current trust-root/revocation guidance. Local results and network failure are not trusted authorization.

| Action | Proposed policy |
|---|---|
| Ordinary page | Recent cached evidence where appropriate |
| Login | Session-scoped evidence |
| Password change | Fresh action-specific verification |
| Transfer/payment | Fresh request-bound verification |
| Offline/provider failure | Explicit retry or restrict sensitive operation |

Current reuse defaults to ten minutes for eligible checks; direct checks request verification subject to shared in-flight work. Test concurrency, timeout, late responses, quota and key lifecycle. Preserve evidence instead of silently overriding one source with another.

## App signing and iOS

Distinguish certificate source coverage from certificate match. Test Play App Signing, key rotation, split APKs, supported signature schemes including v3.2, and legitimate alternative distribution. A matching signing certificate does not establish runtime trust.

App Attest is app-instance/request authenticity evidence, not direct proof of a non-jailbroken device. Verify registration, assertions, counters, environment, identity and applicable validation categories on the backend; evaluate privacy-aware fraud metrics and reinstall/key recovery.

## Acceptance criteria

Server contract tests cover valid, invalid, missing, stale, replayed and mismatched-action proofs, timeout, offline, key rotation and optional signals. Sensitive operations enforce server-side policy; API migration and evidence provenance are documented.

References: [Play Integrity](https://developer.android.com/google/play/integrity/overview), [verdicts](https://developer.android.com/google/play/integrity/verdicts), [standard requests](https://developer.android.com/google/play/integrity/standard), [key attestation](https://developer.android.com/privacy-and-security/security-key-attestation), [Google keyattestation](https://github.com/android/keyattestation), [APK signing](https://source.android.com/docs/security/features/apksigning), [Apple App Attest](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server), [Apple fraud risk](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk).
