import Foundation
import Security

/// Compares the bundle ID and the team that signed the app with the expected ones.
final class AppIntegrityDetector: ConfigurableThreatDetector {
  let id = "appIntegrity"

  private let bundleId: String?
  private let readTeamId: () -> String?
  private let readSignature: () -> Set<String>?

  init(
    bundleId: String? = Bundle.main.bundleIdentifier,
    readTeamId: @escaping () -> String? = AppIntegrityDetector.signingTeamId,
    readSignature: @escaping () -> Set<String>? = CodeSignature.teamIds
  ) {
    self.bundleId = bundleId
    self.readTeamId = readTeamId
    self.readSignature = readSignature
  }

  func check(config: [String: Any]) -> DetectionResult {
    let bundleIds = config["iosBundleIds"] as? [String] ?? []
    let expectedTeam = config["iosTeamId"] as? String
    if bundleIds.isEmpty && expectedTeam == nil { return .unknown("notConfigured") }

    let signers = expectedTeam == nil ? nil : readSignature()
    // The Keychain is the second choice: its groups of some old apps start with a
    // prefix that is not the team ID.
    let team = expectedTeam == nil || signers != nil ? nil : readTeamId()
    var findings: [String] = []
    if !bundleIds.isEmpty, !bundleIds.contains(bundleId ?? "") {
      findings.append("bundle:\(bundleId ?? "none")")
    }
    if let team, team != expectedTeam { findings.append("team:\(team)") }
    for signer in (signers ?? []).sorted() where signer != expectedTeam {
      findings.append("signature:\(signer.isEmpty ? "none" : signer)")
    }
    if findings.isEmpty && expectedTeam != nil && team == nil && signers == nil { return .unknown() }
    return DetectionResult(findings: findings)
  }

  /// iOS puts the team ID before the name of the app's Keychain group.
  static func signingTeamId() -> String? {
    let item: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: "app_security_handler",
      kSecAttrAccount as String: "team",
    ]
    let read = item.merging([kSecReturnAttributes as String: true]) { $1 }
    var found: CFTypeRef?
    if SecItemCopyMatching(read as CFDictionary, &found) == errSecItemNotFound {
      let add = read.merging([
        kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
      ]) { $1 }
      SecItemAdd(add as CFDictionary, &found)
    }
    // Always written again, so that it describes the app as it is signed now.
    SecItemDelete(item as CFDictionary)
    let group = (found as? [String: Any])?[kSecAttrAccessGroup as String] as? String
    return group.flatMap(teamId)
  }

  static func teamId(fromGroup group: String) -> String? {
    guard let prefix = group.split(separator: ".").first, prefix.count == 10,
      prefix.allSatisfy({ $0.isASCII && ($0.isNumber || $0.isUppercase) })
    else { return nil }
    return String(prefix)
  }
}
