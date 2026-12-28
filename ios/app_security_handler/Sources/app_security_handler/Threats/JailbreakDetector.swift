/// Looks for the traces that jailbreaks leave behind.
///
/// Tools that hide a jailbreak can hide all of them, so `inactive` means only
/// that nothing was found.
final class JailbreakDetector: ThreatDetector {
  let id = "root"

  private static let files = [
    "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app",
    "/Applications/Filza.app", "/Library/MobileSubstrate/MobileSubstrate.dylib",
    "/var/jb", "/private/preboot/jb", "/var/lib/cydia", "/private/var/lib/apt", "/etc/apt",
    "/usr/sbin/sshd", "/usr/bin/sshd", "/usr/libexec/sftp-server", "/bin/bash",
    "/usr/lib/libjailbreak.dylib", "/.installed_unc0ver", "/.bootstrapped_electra",
    "/.installed_dopamine", "/var/checkra1n.dmg", "/private/var/binpack",
    "/cores/binpack",
  ]

  /// roothide gives its folder a random name, but always with the same start.
  private static let libraryFolders = [
    (path: "/var/jb/", name: "/var/jb"), (path: "/.jbroot-", name: ".jbroot"),
  ]

  private let probe: ProcessProbe
  private let onSimulator: Bool
  private let onMac: Bool

  init(
    probe: ProcessProbe = ProcessProbe(), onSimulator: Bool = isSimulator, onMac: Bool = isMac
  ) {
    self.probe = probe
    self.onSimulator = onSimulator
    self.onMac = onMac
  }

  func check() -> DetectionResult {
    // The Simulator shows the files of the Mac.
    if onSimulator { return .unknown("simulator") }
    if onMac { return .unknown("mac") }
    var findings = Self.files.filter(probe.exists).map {
      (probe.existsInLibrary($0) ? "file:" : "hidden:") + $0
    }
    if probe.canWriteOutsideSandbox() { findings.append("sandbox") }
    let isWritable = probe.isSystemWritable()
    let isCovered = probe.isLibraryFolderCovered()
    if isWritable == true { findings.append("volume:writable") }
    if isCovered == true { findings.append("mount:/usr/lib") }
    let libraries = probe.loadedLibraries()
    findings += Self.libraryFolders.filter { folder in
      libraries.contains { $0.contains(folder.path) }
    }.map { "library:\($0.name)" }
    // Half of the check is not a good answer.
    if findings.isEmpty && (isWritable == nil || isCovered == nil) { return .unknown("noMounts") }
    return DetectionResult(findings: findings)
  }
}
