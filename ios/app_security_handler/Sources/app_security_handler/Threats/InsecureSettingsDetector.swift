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
    var findings = httpFindings
    if isOn(info["UIFileSharingEnabled"]) { findings.append("fileSharing") }
    return DetectionResult(findings: findings.filter { !accepted.contains($0) })
  }

  private var httpFindings: [String] {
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
    }
    return findings
  }

  private func isOn(_ value: Any?) -> Bool { value as? Bool == true }
}
