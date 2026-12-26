import Foundation
import LocalAuthentication

/// What iOS says about the enrolled fingerprints or face.
enum BiometricsState: Equatable {
  /// It changes when a fingerprint or face is added or removed.
  case enrolled(String)
  case notEnrolled

  /// For example, locked after too many attempts, or not allowed for this app.
  case unavailable
}

/// Reports that a fingerprint or face was added or removed since the first check.
///
/// The user is never asked to authenticate.
final class BiometricsDetector: ThreatDetector {
  let id = "biometricsChanged"

  private let storage: DeviceStorage
  private let readState: () -> BiometricsState

  init(
    storage: DeviceStorage,
    readState: @escaping () -> BiometricsState = BiometricsDetector.systemState
  ) {
    self.storage = storage
    self.readState = readState
  }

  func check() -> DetectionResult {
    let state = readState()
    switch (storage.readKeychain(.biometrics), state) {
    case (.failed, _), (_, .unavailable): return .unknown()
    case (.missing, .notEnrolled): return .unknown("noBiometrics")
    case (.missing, .enrolled(let current)):
      return storage.writeKeychain(.biometrics, current)
        ? DetectionResult(findings: []) : .unknown()
    case (.value, .notEnrolled): return DetectionResult(findings: ["removed"])
    case (.value(let saved), .enrolled(let current)):
      return DetectionResult(findings: saved == current ? [] : ["changed"])
    }
  }

  static func systemState() -> BiometricsState {
    let context = LAContext()
    var error: NSError?
    guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
      return error?.domain == LAError.errorDomain
        && error?.code == LAError.Code.biometryNotEnrolled.rawValue ? .notEnrolled : .unavailable
    }
    // iOS 18 has a new API for it, but iOS 15 needs this one. Apple warns that a
    // major iOS update can change the value in exceptional cases.
    guard let domain = context.evaluatedPolicyDomainState else { return .unavailable }
    return .enrolled(domain.base64EncodedString())
  }
}
