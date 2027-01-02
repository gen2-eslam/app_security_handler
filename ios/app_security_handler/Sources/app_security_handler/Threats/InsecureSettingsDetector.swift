import Foundation

/// Finds settings in the app's `Info.plist` that make it easier to attack. It is not
/// about the user.
final class InsecureSettingsDetector: ConfigurableThreatDetector {
  let id = "insecureSettings"

  private let info: [String: Any]

  init(info: [String: Any] = Bundle.main.infoDictionary ?? [:]) {
    self.info = info
  }

  func check(config: [String: Any]) -> DetectionResult {
    let accepted = config["acceptedSettings"] as? [String] ?? []
    var findings = transportFindings
    let isShared = isOn(info["UIFileSharingEnabled"])
    if isShared { findings.append("fileSharing") }
    // Then the user can also open the Documents folder in the Files app and in other apps.
    if isOn(info["UISupportsDocumentBrowser"])
      || isShared && isOn(info["LSSupportsOpeningDocumentsInPlace"])
    {
      findings.append("fileSharing:otherApps")
    }
    return DetectionResult(findings: findings.filter { !accepted.contains($0) })
  }

  private var transportFindings: [String] {
    let transport = info["NSAppTransportSecurity"] as? [String: Any] ?? [:]
    var findings: [String] = []
    // iOS ignores the general key if one of the narrower ones is there.
    let narrower = [
      "NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia",
      "NSAllowsLocalNetworking",
    ]
    if isOn(transport["NSAllowsArbitraryLoads"]), narrower.allSatisfy({ transport[$0] == nil }) {
      findings.append("http")
    }
    if isOn(transport["NSAllowsArbitraryLoadsInWebContent"]) { findings.append("http:web") }
    if isOn(transport["NSAllowsArbitraryLoadsForMedia"]) { findings.append("http:media") }
    let domains = transport["NSExceptionDomains"] as? [String: Any] ?? [:]
    for (domain, value) in domains.sorted(by: { $0.key < $1.key }) {
      let rules = value as? [String: Any]
      if isOn(rules?["NSExceptionAllowsInsecureHTTPLoads"]) { findings.append("http:\(domain)") }
      // Without the key, iOS needs TLS 1.2.
      let version = rules?["NSExceptionMinimumTLSVersion"] as? String
      if version == "TLSv1.0" || version == "TLSv1.1" { findings.append("tls:\(domain)") }
      // Then someone who gets the key of the server later can read old traffic.
      if rules?["NSExceptionRequiresForwardSecrecy"] as? Bool == false {
        findings.append("forwardSecrecy:\(domain)")
      }
    }
    return findings
  }

  private func isOn(_ value: Any?) -> Bool { value as? Bool == true }
}
