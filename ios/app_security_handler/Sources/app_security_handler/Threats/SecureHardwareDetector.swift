import CryptoKit

/// Reports a device without a Secure Enclave.
final class SecureHardwareDetector: ThreatDetector {
  let id = "secureHardwareMissing"

  private let isAvailable: () -> Bool

  init(isAvailable: @escaping () -> Bool = { SecureEnclave.isAvailable }) {
    self.isAvailable = isAvailable
  }

  func check() -> DetectionResult {
    DetectionResult(findings: isAvailable() ? [] : ["noSecureEnclave"])
  }
}
