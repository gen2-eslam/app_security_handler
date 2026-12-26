/// Looks for hooking frameworks inside this process, such as Frida and Substrate.
final class HookDetector: ThreatDetector {
  let id = "hooks"

  private static let fridaPort: UInt16 = 27042
  private static let libraries = [
    "frida", "cynject", "libcycript", "mobilesubstrate", "substrateloader", "substitute",
    "libhooker", "ellekit", "tweakinject", "tweakloader", "sslkillswitch", "systemhook",
  ]

  private let probe: ProcessProbe

  init(probe: ProcessProbe = ProcessProbe()) {
    self.probe = probe
  }

  func check() -> DetectionResult {
    let loaded = probe.loadedLibraries().map { $0.lowercased() }
    var findings = Self.libraries.filter { name in loaded.contains { $0.contains(name) } }
      .map { "library:\($0)" }
    if probe.isLocalPortOpen(Self.fridaPort) { findings.append("port:\(Self.fridaPort)") }
    return DetectionResult(findings: findings)
  }
}
