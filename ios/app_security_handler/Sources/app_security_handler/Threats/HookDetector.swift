import Foundation

/// Looks for hooking frameworks inside this process, such as Frida and Substrate.
///
/// Most checks look for known names, which a changed version can avoid. The code
/// check does not need a name.
final class HookDetector: ThreatDetector {
  let id = "hooks"

  private static let fridaPort: UInt16 = 27042
  private static let libraries = [
    "frida", "cynject", "libcycript", "mobilesubstrate", "substrateloader", "substitute",
    "libhooker", "ellekit", "tweakinject", "tweakloader", "sslkillswitch", "systemhook",
  ]

  private static let threads = ["gum-js-loop", "pool-frida", "frida-"]

  private let probe: ProcessProbe

  init(probe: ProcessProbe = ProcessProbe()) {
    self.probe = probe
  }

  func check() -> DetectionResult {
    // An honest app can have "friday" in its name, and "frida" is a part of it.
    let loaded = probe.loadedLibraries().map {
      $0.lowercased().replacingOccurrences(of: "friday", with: "")
    }
    var findings = Self.libraries.filter { name in loaded.contains { $0.contains(name) } }
      .map { "library:\($0)" }
    let threads = probe.threadNames()
    findings += Self.threads.filter { name in threads.contains { $0.hasPrefix(name) } }
      .map { "thread:\($0)" }
    findings += probe.hiddenLibraries().map { "hidden:\($0)" }
    if probe.isLocalPortOpen(Self.fridaPort) { findings.append("port:\(Self.fridaPort)") }
    let modifiedCode = probe.modifiedCode()
    findings += (modifiedCode ?? []).filter { $0 != "generated" }.map { "code:\($0)" }
    findings += probe.changedFunctions()
    // iOS itself can make code in memory, so that alone is no proof.
    if !findings.isEmpty, modifiedCode?.contains("generated") == true {
      findings.append("code:generated")
    }
    if findings.isEmpty && modifiedCode == nil { return .unknown() }
    return DetectionResult(findings: findings)
  }
}
