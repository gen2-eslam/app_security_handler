import Foundation

/// Finds the iOS Simulator.
final class SimulatorDetector: ThreatDetector {
  let id = "emulator"

  func check() -> DetectionResult {
    let environment = ProcessInfo.processInfo.environment
    let found = isSimulator || environment["SIMULATOR_DEVICE_NAME"] != nil
    return DetectionResult(findings: found ? ["simulator"] : [])
  }
}
