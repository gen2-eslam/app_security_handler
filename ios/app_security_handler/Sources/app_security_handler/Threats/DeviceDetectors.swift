import UIKit

/// Reports that the app's data came from another device, for example from a
/// backup.
///
/// A random ID is kept in the Keychain, where it never leaves the device, and
/// next to the app's data, which moves with a backup.
final class DeviceBindingDetector: ThreatDetector {
  let id = "deviceBinding"

  private let storage: DeviceStorage

  init(storage: DeviceStorage) {
    self.storage = storage
  }

  func check() -> DetectionResult {
    let device: String
    switch storage.readKeychain(.device) {
    case .value(let saved): device = saved
    case .failed: return .unknown()
    case .missing:
      if storage.readFile() != nil { return DetectionResult(findings: ["deviceChanged"]) }
      device = UUID().uuidString
      guard storage.writeKeychain(.device, device) else { return .unknown() }
    }
    guard let data = storage.readFile() else {
      // First start, or a reinstall on the same device.
      storage.writeFile(device)
      return DetectionResult(findings: [])
    }
    return DetectionResult(findings: data == device ? [] : ["deviceChanged"])
  }
}

/// Reports that the app was removed and installed again.
///
/// iOS then gives it a new `identifierForVendor`, unless another app of the same
/// vendor is still installed. The old one is still in the Keychain.
final class DeviceIdDetector: ThreatDetector {
  let id = "deviceIdChanged"

  private let storage: DeviceStorage
  private let readVendorId: () -> String?

  init(
    storage: DeviceStorage,
    readVendorId: @escaping () -> String? = {
      DispatchQueue.main.sync { UIDevice.current.identifierForVendor?.uuidString }
    }
  ) {
    self.storage = storage
    self.readVendorId = readVendorId
  }

  func check() -> DetectionResult {
    guard let current = readVendorId() else { return .unknown() }
    switch storage.readKeychain(.vendorId) {
    case .value(let saved):
      return DetectionResult(findings: saved == current ? [] : ["reinstalled"])
    case .failed: return .unknown()
    case .missing:
      return storage.writeKeychain(.vendorId, current)
        ? DetectionResult(findings: []) : .unknown()
    }
  }
}
