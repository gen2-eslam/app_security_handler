# Android runtime integrity and debugger detection

## Baseline

Local library/thread observations, memory/code integrity, function-table and Java method inspection, cross-layer answer comparison and debugger observations exist. Version 1.9.0 adds memory-loaded library and per-thread debugger evidence. These signals differ in confidence and are not guarantees.

| ID | Proposal | Priority | Effort |
|---|---|---|---|
| RT-01 | Define security-engine integrity requirements and backend authorization for sensitive operations | P0 | L |
| RT-02 / ASH-03 | Preserve incomplete comparison outcomes rather than conflating unavailable and matching results | P1 | M |
| RT-03 | Classify runtime evidence by confidence and completeness | P1 | M |
| RT-04 | Validate 4 KB/16 KB compatibility in release builds with third-party SDKs | P0 | M |
| RT-05 | Validate legitimate instrumentation, profiling and transient debugger states | P0 | M |
| RT-06 | Measure CPU, memory, wall time, battery and repeated check cost | P1 | M |

## Requirements

Capture matching, mismatching and unavailable observations separately. A validated code integrity discrepancy is stronger evidence than an isolated generic runtime indicator. Do not assign arbitrary scores without measurement. Maintain independent evidence provenance and treat local runtime checks as defense in depth, never a trusted authorization boundary. The 1.8.0 16 KB correction is targeted, not a universal compatibility guarantee. Preserve tester behavior and production policy separation. Keep expensive work off the UI thread.

## Acceptance criteria

- Clean release, incomplete data, transient system activity, legitimate SDKs and both page sizes are tested.
- Stable evidence identifiers and confidence semantics are documented.
- Performance and false-positive measurements are recorded by OS/SDK combination.
- Sensitive server operations enforce authorization independently of local checks.

References: [OWASP MASVS](https://mas.owasp.org/MASVS/), [MASTG](https://mas.owasp.org/MASTG/), [Android page sizes](https://developer.android.com/guide/practices/page-sizes), [DetectFrida](https://github.com/darvincisec/DetectFrida), [Duck Detector](https://github.com/eltavine/Duck-Detector-Refactoring).
