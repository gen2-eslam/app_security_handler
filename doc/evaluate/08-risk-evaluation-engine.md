# Proposed risk evaluation engine

> Written for 1.9.0. See the [current state](README.md#status-in-1100).

Status: design proposal, not an implementation contract. Preserve detected, notDetected and unknown as compatible public threat states. ThreatStatus already includes details and source; the existing documentation warns that details strings are not stable and unknown is not safe.

## Architecture

1. Evidence collection: local platform and verified backend observations with independent provenance.
2. Normalization: stable identifiers, category, source, observation state, coverage, freshness, platform support, confidence and privacy-filtered diagnostics.
3. Risk evaluation: correlate independent observations; do not count repeated/dependent signals independently. Severity (impact) differs from confidence (quality of evidence). Avoid arbitrary numerical scores without calibration.
4. Policy: configurable by application and sensitive operation; enforce critical authorization on the server.
5. Outcome: allow, monitor, warn, step-up/retry or deny, with accessible remediation and explicit unavailable state.

| Context | Illustrative policy |
|---|---|
| VPN during normal use | Allow/monitor |
| Call during transfer | Warn or step-up |
| Unknown accessibility service | Assess context and offer accessible remediation |
| Attestation unavailable | Retry or restrict sensitive operation |
| Corroborated compromise evidence | Elevated-risk policy |
| Backend rejects app authenticity | Deny protected request |

Examples are not measured thresholds.

## SecurityGate startup (ASH-01)

The existing widget intentionally shows its child during initial checks and treats unknown as neither lock nor unlock. Preserve default compatibility but provide an optional verification state for sensitive apps. Support timeout, unavailable state, retry, clear accessible explanation and host-defined policy. Protected data should not be fetched/mounted before authorization where required. Hiding UI is not a security boundary; the backend must enforce access.

## Compatibility and reporting

Keep existing streams and enum values. Add structured evidence IDs for programmatic use, version schema and policy, distinguish unknown/partial/unsupported/stale/failed, and preserve source trust levels. Retain opt-in features and testing mode. Avoid sending raw paths, installed-app inventories or unnecessary identifiers by default. Offer reporting hooks rather than mandatory telemetry. Document migration before default changes.

## Acceptance

- RISK-01 (P1): approved schema and compatibility tests.
- RISK-02 (P1): independent evidence and policy tests.
- RISK-03 (P0): optional startup verification and lifecycle tests.
- RISK-04 (P2): versioned policy and privacy review.
- RISK-05 (P2): reference reporting/backend integration.

References: [checks](../checks.md), [server](../server.md), [OWASP MASVS](https://mas.owasp.org/MASVS/).
