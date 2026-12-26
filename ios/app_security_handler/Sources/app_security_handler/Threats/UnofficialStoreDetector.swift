import Foundation

/// Finds an app that was not installed by the App Store or TestFlight.
///
/// Apple removes the provisioning profile from the apps it distributes. Builds
/// from Xcode, ad hoc and enterprise builds, and most resigned copies keep it.
final class UnofficialStoreDetector: ThreatDetector {
  let id = "unofficialStore"

  private let hasProfile: () -> Bool
  private let onSimulator: Bool

  init(
    hasProfile: @escaping () -> Bool = {
      Bundle.main.path(forResource: "embedded", ofType: "mobileprovision") != nil
    },
    onSimulator: Bool = isSimulator
  ) {
    self.hasProfile = hasProfile
    self.onSimulator = onSimulator
  }

  func check() -> DetectionResult {
    if onSimulator { return .unknown("simulator") }
    return DetectionResult(findings: hasProfile() ? ["provisioningProfile"] : [])
  }
}
