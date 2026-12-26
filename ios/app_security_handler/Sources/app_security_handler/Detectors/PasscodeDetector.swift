import Foundation
import LocalAuthentication

/// Finds out whether the device has a passcode, without asking the user to
/// authenticate.
///
/// `active` means that one is set, so here the risky state is `inactive`.
///
/// iOS does not announce passcode changes, so this check is not observable.
final class PasscodeDetector: ThreatDetector {
  let id = "passcode"

  func check() -> DetectionResult {
    var error: NSError?
    // Not the biometrics policy, which also fails when only Face ID is off.
    let canEvaluate = LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: &error)
    return Self.evaluate(canEvaluate: canEvaluate, error: error)
  }

  static func evaluate(canEvaluate: Bool, error: NSError?) -> DetectionResult {
    if canEvaluate { return DetectionResult(state: .active) }
    let isNotSet =
      error?.domain == LAError.errorDomain && error?.code == LAError.Code.passcodeNotSet.rawValue
    return DetectionResult(state: isNotSet ? .inactive : .unknown)
  }
}
