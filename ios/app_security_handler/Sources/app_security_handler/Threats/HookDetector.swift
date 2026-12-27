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

  /// The exact names of the same libraries inside the app, where a changed copy of the
  /// app has them. An honest app can have a part of these words in its names.
  private static let namesInApp: Set = [
    "fridagadget", "frida-gadget", "libfridagadget", "libfrida-gadget", "fridaagent",
    "frida-agent", "libfrida-agent", "cynject", "libcycript", "mobilesubstrate",
    "substrateloader", "substitute", "libsubstitute",
    "substitute-loader", "libhooker", "ellekit", "libellekit", "tweakinject", "tweakloader",
    "sslkillswitch", "sslkillswitch2", "systemhook",
  ]

  private static let threads = ["gum-js-loop", "pool-frida", "frida-"]

  private let probe: ProcessProbe
  private let appFolder: String

  init(probe: ProcessProbe = ProcessProbe(), appFolder: String = Bundle.main.bundlePath) {
    self.probe = probe
    self.appFolder = Self.withoutPrivate(appFolder)
  }

  /// `/var` is a link to `/private/var`, and iOS uses both names.
  private static func withoutPrivate(_ path: String) -> String {
    path.hasPrefix("/private/") ? String(path.dropFirst("/private".count)) : path
  }

  /// What to search for a known name. Empty for the app's own files.
  private func searchable(_ path: String) -> String {
    let path = Self.withoutPrivate(path)
    guard path.hasPrefix(appFolder + "/") else { return path.lowercased() }
    let file = path.split(separator: "/").last.map { $0.lowercased() } ?? ""
    let name = file.hasSuffix(".dylib") ? String(file.dropLast(".dylib".count)) : file
    return Self.namesInApp.contains(name) ? name : ""
  }

  func check() -> DetectionResult {
    // "friday" is an honest word, and "frida" is a part of it.
    let loaded = probe.loadedLibraries().map {
      searchable($0).replacingOccurrences(of: "friday", with: "")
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
