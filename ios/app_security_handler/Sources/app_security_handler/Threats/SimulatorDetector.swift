import Darwin
import Foundation
import Metal

/// What tells a virtual iPhone apart from a real one. Tests replace it.
struct HardwareProbe {
  var exists: (String) -> Bool = ProcessProbe().exists

  /// The name of the main board, such as `D73AP`.
  var board: () -> String = { HardwareProbe.text("hw.model") }

  /// Whether the kernel says that it runs in a virtual machine.
  var isVirtualMachine: () -> Bool = {
    var value: Int32 = 0
    var size = MemoryLayout<Int32>.size
    return sysctlbyname("kern.hv_vmm_present", &value, &size, nil, 0) == 0 && value == 1
  }

  /// Every iPhone and iPad has a GPU for Metal.
  var hasGPU: () -> Bool = { MTLCreateSystemDefaultDevice() != nil }

  private static func text(_ name: String) -> String {
    var size = 0
    guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 0 else { return "" }
    var value = [UInt8](repeating: 0, count: size)
    guard sysctlbyname(name, &value, &size, nil, 0) == 0 else { return "" }
    return String(decoding: value.prefix { $0 != 0 }, as: UTF8.self)
  }
}

/// Finds the iOS Simulator, and virtual iPhones such as those of Corellium.
///
/// A virtual iPhone runs the same app as a real one. Its owner controls the whole
/// system and can hide each of these signs. They have not been tested on one, so
/// they only make the answer unknown, which never locks an app.
final class SimulatorDetector: ThreatDetector {
  let id = "emulator"

  private static let files = ["/usr/libexec/corelliumd"]
  private static let boards = ["VPHONE", "VRESEARCH"]

  private let probe: HardwareProbe
  private let onSimulator: Bool
  private let onMac: Bool

  init(
    probe: HardwareProbe = HardwareProbe(),
    onSimulator: Bool = isSimulator
      || ProcessInfo.processInfo.environment["SIMULATOR_DEVICE_NAME"] != nil,
    onMac: Bool = isMac
  ) {
    self.probe = probe
    self.onSimulator = onSimulator
    self.onMac = onMac
  }

  func check() -> DetectionResult {
    if onSimulator { return DetectionResult(findings: ["simulator"]) }
    // A Mac is no iPhone, so the rest says nothing about it.
    if onMac { return DetectionResult(findings: []) }
    var findings = Self.files.filter(probe.exists).map { "file:\($0)" }
    let board = probe.board()
    if Self.boards.contains(where: board.uppercased().hasPrefix) {
      findings.append("board:\(board)")
    }
    if probe.isVirtualMachine() { findings.append("virtualMachine") }
    if !probe.hasGPU() { findings.append("noGpu") }
    return DetectionResult(state: findings.isEmpty ? .inactive : .unknown, details: findings)
  }
}
