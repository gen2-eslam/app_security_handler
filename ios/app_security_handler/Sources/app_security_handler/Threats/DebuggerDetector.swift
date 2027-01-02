import Darwin

#if canImport(app_security_handler_native)
  import app_security_handler_native
#endif

/// Finds an attached debugger, such as the one Xcode attaches.
///
/// iOS also remembers that it had to accept changed code in this process. A debugger
/// needs that, and so do most jailbreaks to put their libraries into apps.
final class DebuggerDetector: ThreatDetector {
  let id = "debugger"

  private let readFlags: () -> Int32?

  private let acceptsChangedCode: () -> Bool?

  init(
    readFlags: @escaping () -> Int32? = DebuggerDetector.processFlags,
    acceptsChangedCode: @escaping () -> Bool? = DebuggerDetector.acceptsChangedCode
  ) {
    self.readFlags = readFlags
    self.acceptsChangedCode = acceptsChangedCode
  }

  func check() -> DetectionResult {
    let flags = readFlags()
    var findings = (flags ?? 0) & P_TRACED != 0 ? ["native"] : []
    let isAccepted = acceptsChangedCode()
    if isAccepted == true { findings.append("changedCodeAllowed") }
    if findings.isEmpty && (flags == nil || isAccepted == nil) { return .unknown("noStatus") }
    return DetectionResult(findings: findings)
  }

  /// Nil if iOS does not tell.
  static func acceptsChangedCode() -> Bool? {
    #if arch(x86_64)
      // Only the Simulator on an Intel Mac, which has no such flag.
      return false
    #else
      let debugged: UInt32 = 0x1000_0000
      var flags: UInt32 = 0
      return ash_signing_flags(&flags) ? flags & debugged != 0 : nil
    #endif
  }

  /// Asks the kernel directly, because hooks of `sysctl` often hide a debugger.
  static func processFlags() -> Int32? {
    var flags: Int32 = 0
    if ash_process_flags(&flags) { return flags }
    var info = kinfo_proc()
    var size = MemoryLayout<kinfo_proc>.stride
    var name = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
    guard sysctl(&name, UInt32(name.count), &info, &size, nil, 0) == 0 else { return nil }
    return info.kp_proc.p_flag
  }
}
