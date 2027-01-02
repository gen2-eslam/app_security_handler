# Roadmap and implementation backlog

> Written for 1.9.0. See the [current state](README.md#status-in-1100).

Proposed sequencing only. Version labels are illustrative, not release commitments. Confirm semantic versioning and backward compatibility before scheduling. No implementation or version change is included.

## Phase A — Stability (illustrative 1.9.x)

- [ ] TEST-01/02, IOS-01/02: stock and authorized lab devices, 4/16 KB, Play/TestFlight/App Store.
- [ ] RT-04/05: third-party SDK compatibility and transient debugger tests.
- [ ] ASH-03/05: incomplete observation coverage; compatible fixes only.
- [ ] ASH-01/RISK-03: design optional startup verification, schedule new API in suitable minor release.
- [ ] TEST-04: measure latency/resource baseline.

Exit: agreed clean matrix has no unexplained critical flags; incomplete checks and enforcement policy reviewed.

## Phase B — Attestation and fraud (illustrative 1.10.0)

- [ ] ATT-03/04: session/action-bound verification and freshness.
- [ ] ATT-05/06: optional Google risk signals and App Attest lifecycle.
- [ ] FR-01/02/03: independent capability rules and provider risk.
- [ ] NET-01: iOS call observation feasibility.
- [ ] NET-06/07/09: network coverage, pin rotation and recovery.

Exit: verified backend contract, missing fields and safe fallback, privacy reviewed.

## Phase C — Structured evaluation (illustrative 1.11.0)

- [ ] RISK-01/02: stable evidence model, completeness and confidence.
- [ ] AND-01/02/03/06, ATT-01/02: independent classifications and local/server evidence.
- [ ] FR-04/05/06/08: fraud context, accessibility and remediation.
- [ ] IOS-03/04 and RT-03: runtime evidence semantics.
- [ ] TEST-03/05: reproducible results and staged rollout.

Exit: compatibility tests, action-specific policy, privacy review.

## Phase D — SDK maturity (illustrative 2.0.0 or later)

- [ ] ATT-08/RISK-05: reference backend contracts and privacy-aware reporting.
- [ ] RISK-04/FR-07: authenticated versioned policy/rule delivery research.
- [ ] AND-04/05, IOS-05/06: indicator maintenance and experimental research with opt-in validation.
- [ ] TEST-03/04, RT-06: maintain regression lab, benchmarks and OWASP mapping.
- [ ] IOS-07, NET-02/03/04/05/08: platform compliance, lifecycle, privacy and network policy research; prioritize any enforcement-safety prerequisite earlier.
- [ ] Review migration, licenses, dependencies, supported OS and API ergonomics.

Exit: reproducible evidence of agreed claims, documented backend responsibilities, migration and support policy. No certification claim unless independently assessed.

## Dependencies

| Decision | Before |
|---|---|
| Target threat model and permitted environments | Policy defaults |
| Device lab and OS/channel matrix | Hard enforcement/detection claims |
| Backend owner, session contract, provider eligibility | Attestation work |
| Accessibility/privacy/store compliance | Fraud and reporting changes |
| API compatibility and semantic versioning | New types/defaults |
| Measured performance and false-positive budget | Production enforcement |

Effort S/M/L means narrow, multi-file/platform, or substantial architecture/external dependencies; not time commitments. Each linked topical document defines acceptance criteria. Do not mark an item complete without review and recorded evidence.
