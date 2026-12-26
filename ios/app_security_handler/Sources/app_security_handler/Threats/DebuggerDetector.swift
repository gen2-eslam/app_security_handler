import Darwin

/// Finds an attached debugger, such as the one Xcode attaches.
final class DebuggerDetector: ThreatDetector {
  let id = "debugger"

  private let readFlags: () -> Int32?

  init(readFlags: @escaping () -> Int32? = DebuggerDetector.processFlags) {
    self.readFlags = readFlags
  }

  func check() -> DetectionResult {
    guard let flags = readFlags() else { return .unknown() }
    return DetectionResult(findings: flags & P_TRACED != 0 ? ["native"] : [])
  }

  static func processFlags() -> Int32? {
    var info = kinfo_proc()
    var size = MemoryLayout<kinfo_proc>.stride
    var name = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
    guard sysctl(&name, UInt32(name.count), &info, &size, nil, 0) == 0 else { return nil }
    return info.kp_proc.p_flag
  }
}
