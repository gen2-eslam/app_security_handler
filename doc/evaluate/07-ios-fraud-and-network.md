# iOS user protection and network security

| ID | Proposal | Priority | Effort |
|---|---|---|---|
| NET-01 | Study opt-in iOS call observation via documented CallKit APIs | P1 | M |
| NET-02 | Validate capture, mirroring, external displays, scenes/windows and app switcher | P1 | M |
| NET-03 | Clipboard lifecycle and residual exposure | P1 | M |
| NET-04 | Legitimate alternative distribution and provisioning | P1 | M |
| NET-05 | Secure-field behavior and App Review compatibility | P0 | M |
| NET-06 / ASH-08 | Transport inventory and integration coverage | P1 | M |
| NET-07 | TLS identity and pin rotation tests | P1 | M |
| NET-08 | Research authenticated policy updates if required | P2 | L |
| NET-09 | Staged rotation and recovery guidance | P1 | M |

CXCallObserver is a candidate for system-exposed call state; it cannot guarantee coverage of every VoIP application. Do not collect call content or identifiers unnecessarily. Treat calls as contextual risk, not proof of fraud.

Capture detection is not always prevention. Test screenshots, recording/mirroring, app-switcher snapshots, multiple scenes, native plugin windows and lifecycle. Keep undocumented secure-field screenshot behavior opt-in and limited. Clipboard clearing is best effort; no app can prevent external photography.

## Certificate pinning

Current Dart client supports SPKI SHA-256, backup pins, host-specific rules and authority pinning. See [existing guide](../certificate_pinning.md).

| Transport | Baseline coverage |
|---|---|
| Dio / Retrofit | Only with configured client |
| package:http | Only with configured IOClient |
| WebView, native SDKs, default Image.network | Not automatically covered |
| Flutter web | Not supported by dart:io client |

Document transport inventory and evaluate native protections separately. Test backup pins, key rotation, expiration, redirects, unlisted hosts, proxies, authority changes and hostname checks. Do not weaken default TLS validation; pinning is threat-model-specific and requires safe operational rotation. Authority pinning is broader than key pinning. A fully controlled client is not a trusted security boundary.

Acceptance: documented physical-device/window coverage; CallKit feasibility validated; TLS tests show rejection of invalid/unlisted connections and successful planned rotation; recovery, privacy and accessibility reviewed.

References: [CXCallObserver](https://developer.apple.com/documentation/callkit/cxcallobserver), [App Review](https://developer.apple.com/app-store/review/guidelines/), [OWASP pinning](https://cheatsheetseries.owasp.org/cheatsheets/Pinning_Cheat_Sheet.html), [Cloudflare guidance](https://developers.cloudflare.com/ssl/reference/certificate-pinning/).
