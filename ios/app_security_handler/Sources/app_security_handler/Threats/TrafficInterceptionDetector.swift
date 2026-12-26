import CFNetwork
import Foundation

/// Finds a proxy, which someone needs to read the traffic of the device. Companies
/// and schools use one too.
///
/// iOS does not tell apps which certificates the user added.
final class TrafficInterceptionDetector: ThreatDetector {
  let id = "trafficInterception"

  private let readSettings: () -> [String: Any]?

  init(
    readSettings: @escaping () -> [String: Any]? = {
      CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any]
    }
  ) {
    self.readSettings = readSettings
  }

  func check() -> DetectionResult {
    guard let settings = readSettings() else { return .unknown() }
    func isOn(_ key: String) -> Bool { (settings[key] as? NSNumber)?.boolValue == true }

    var findings: [String] = []
    // iOS has no constants for the names with HTTPS.
    for kind in ["HTTP", "HTTPS"] where isOn("\(kind)Enable") {
      guard let host = settings["\(kind)Proxy"] as? String, !host.isEmpty else { continue }
      let port = (settings["\(kind)Port"] as? NSNumber).map { ":\($0)" } ?? ""
      let finding = "proxy:\(host)\(port)"
      if !findings.contains(finding) { findings.append(finding) }
    }
    if isOn("ProxyAutoConfigEnable") || isOn("ProxyAutoDiscoveryEnable") {
      findings.append("proxy:automatic")
    }
    return DetectionResult(findings: findings)
  }
}
