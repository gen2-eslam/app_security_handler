import Foundation

/// Finds changes to the code of this process and to the tables that lead to it.
///
/// It shares its scans with `HookDetector`, which also looks for the names of known tools.
/// This one needs no name, and also looks at memory that lost its protection and at the
/// functions that this package needs.
final class MemoryDetector: ThreatDetector {
  let id = "memoryTampering"

  private let probe: ProcessProbe

  init(probe: ProcessProbe = ProcessProbe()) {
    self.probe = probe
  }

  func check() -> DetectionResult {
    let code = probe.modifiedCode()
    let hidden = probe.hiddenLibraries()
    let changes = probe.memoryChanges()
    let findings =
      (code ?? []).map { "code:\($0)" } + probe.changedFunctions()
      + (hidden ?? []).map { "hidden:\($0)" } + (changes ?? [])
    let missing =
      code == nil
      ? "noCodeCheck" : hidden == nil ? "noLibraryList" : changes == nil ? "noMemoryMap" : nil
    if !findings.allSatisfy(Self.isWeak) {
      return DetectionResult(findings: findings + (missing.map { ["unchecked:\($0)"] } ?? []))
    }
    if let missing { return DetectionResult(state: .unknown, details: [missing] + findings) }
    return DetectionResult(state: .inactive, details: findings)
  }

  /// iOS and honest libraries can cause these too, so alone they are no proof.
  private static func isWeak(_ finding: String) -> Bool {
    finding == "code:generated" || finding.hasPrefix("writableTable:")
  }
}
