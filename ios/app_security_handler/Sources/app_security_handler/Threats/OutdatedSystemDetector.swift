import Foundation

/// Compares the iOS version with the minimum the developer wants.
final class OutdatedSystemDetector: ConfigurableThreatDetector {
  let id = "outdatedSystem"

  private let version: OperatingSystemVersion

  init(version: OperatingSystemVersion = ProcessInfo.processInfo.operatingSystemVersion) {
    self.version = version
  }

  func check(config: [String: Any]) -> DetectionResult {
    guard let minimum = config["minimumIosVersion"] as? String else {
      return .unknown("notConfigured")
    }
    let wanted = minimum.split(separator: ".").compactMap { Int($0) }
    let current = [version.majorVersion, version.minorVersion, version.patchVersion]
    let isOld = current.lexicographicallyPrecedes(
      wanted + Array(repeating: 0, count: max(0, current.count - wanted.count)))
    return DetectionResult(
      findings: isOld ? ["ios:\(current.map(String.init).joined(separator: "."))"] : [])
  }
}
