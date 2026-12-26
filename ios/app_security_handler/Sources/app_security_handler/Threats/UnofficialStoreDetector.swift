import Foundation

/// Finds an app that was not installed by the App Store or TestFlight.
///
/// Apple removes the provisioning profile from the apps it distributes. Builds
/// from Xcode, ad hoc and enterprise builds, and most resigned copies keep it.
/// TrollStore leaves a file next to the apps that it installs.
final class UnofficialStoreDetector: ThreatDetector {
  let id = "unofficialStore"

  private let hasProfile: () -> Bool
  private let exists: (String) -> Bool
  private let onSimulator: Bool

  init(
    hasProfile: @escaping () -> Bool = {
      Bundle.main.path(forResource: "embedded", ofType: "mobileprovision") != nil
    },
    exists: @escaping (String) -> Bool = ProcessProbe().exists,
    onSimulator: Bool = isSimulator
  ) {
    self.hasProfile = hasProfile
    self.exists = exists
    self.onSimulator = onSimulator
  }

  func check() -> DetectionResult {
    if onSimulator { return .unknown("simulator") }
    var findings = hasProfile() ? ["provisioningProfile"] : []
    let folder = Bundle.main.bundleURL.deletingLastPathComponent()
    if ["_TrollStore", "_TrollStoreLite"].contains(where: {
      exists(folder.appendingPathComponent($0).path)
    }) {
      findings.append("trollStore")
    }
    return DetectionResult(findings: findings)
  }
}
