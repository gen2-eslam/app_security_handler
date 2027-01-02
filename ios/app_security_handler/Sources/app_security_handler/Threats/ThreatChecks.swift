import Foundation

/// A check that compares the app with what the developer expects.
protocol ConfigurableThreatDetector: ThreatDetector {
  func check(config: [String: Any]) -> DetectionResult
}

extension ConfigurableThreatDetector {
  func check() -> DetectionResult { check(config: [:]) }
}

extension DetectionResult {
  /// Any finding is a detection.
  init(findings: [String]) {
    self.init(state: findings.isEmpty ? .inactive : .active, details: findings)
  }

  static func unknown(_ details: String...) -> DetectionResult {
    DetectionResult(state: .unknown, details: details)
  }
}

/// Every threat check, by the name Dart uses. Register new ones here.
final class ThreatChecks {
  private let detectors: [String: ThreatDetector]
  private let storage: DeviceStorage
  // Serial, because the checks share items in the Keychain.
  private let queue = DispatchQueue(label: "app_security_handler.threats", qos: .userInitiated)

  init(detectors: [ThreatDetector]? = nil, storage: DeviceStorage = SystemDeviceStorage()) {
    let probe = ProcessProbe().sharingScans()
    let all =
      detectors ?? [
        JailbreakDetector(), HookDetector(probe: probe), MemoryDetector(probe: probe),
        DebuggerDetector(), SimulatorDetector(),
        AppIntegrityDetector(), UnofficialStoreDetector(), SecureHardwareDetector(),
        DeviceBindingDetector(storage: storage), DeviceIdDetector(storage: storage),
        BiometricsDetector(storage: storage), LocationSpoofingDetector(),
        OutdatedSystemDetector(), InsecureSettingsDetector(), TrafficInterceptionDetector(),
      ]
    self.detectors = Dictionary(uniqueKeysWithValues: all.map { ($0.id, $0) })
    self.storage = storage
  }

  /// Calls back on the main thread.
  func check(_ id: String, config: [String: Any], completion: @escaping (DetectionResult) -> Void) {
    queue.async { [detectors] in
      let result: DetectionResult
      switch detectors[id] {
      // For example, a check that only Android has.
      case nil: result = .unknown("notSupported")
      case let detector as ConfigurableThreatDetector: result = detector.check(config: config)
      case let detector?: result = detector.check()
      }
      DispatchQueue.main.async { completion(result) }
    }
  }

  func trustCurrentDevice(completion: @escaping () -> Void) {
    queue.async { [storage, detectors] in
      let usesBiometrics = storage.readKeychain(.biometrics) != .missing
      storage.reset()
      // Their first check remembers the current device.
      _ = detectors["deviceBinding"]?.check()
      _ = detectors["deviceIdChanged"]?.check()
      if usesBiometrics { _ = detectors["biometricsChanged"]?.check() }
      DispatchQueue.main.async(execute: completion)
    }
  }
}
