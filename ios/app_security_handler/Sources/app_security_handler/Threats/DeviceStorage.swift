import Foundation
import Security

enum KeychainAnswer: Equatable {
  case value(String)
  case missing

  /// For example, the device was not unlocked since it started.
  case failed
}

enum KeychainItem: String, CaseIterable {
  case device
  case vendorId
  case biometrics
}

/// Where the device checks remember what they saw. Tests replace it.
protocol DeviceStorage {
  func readKeychain(_ item: KeychainItem) -> KeychainAnswer
  func writeKeychain(_ item: KeychainItem, _ value: String) -> Bool

  /// The file is part of the app's data, so it moves with a backup.
  func readFile() -> String?
  func writeFile(_ value: String)

  func reset()
}

struct SystemDeviceStorage: DeviceStorage {
  private func query(_ item: KeychainItem) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: "app_security_handler",
      kSecAttrAccount as String: item.rawValue,
    ]
  }

  func readKeychain(_ item: KeychainItem) -> KeychainAnswer {
    var found: CFTypeRef?
    let read = query(item).merging([kSecReturnData as String: true]) { $1 }
    switch SecItemCopyMatching(read as CFDictionary, &found) {
    case errSecSuccess:
      return (found as? Data).flatMap { String(data: $0, encoding: .utf8) }.map { .value($0) }
        ?? .failed
    case errSecItemNotFound: return .missing
    default: return .failed
    }
  }

  func writeKeychain(_ item: KeychainItem, _ value: String) -> Bool {
    let add = query(item).merging([
      kSecValueData as String: Data(value.utf8),
      kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
    ]) { $1 }
    return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
  }

  private var file: URL? {
    FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
      .appendingPathComponent("app_security_handler_device")
  }

  func readFile() -> String? {
    file.flatMap { try? String(contentsOf: $0, encoding: .utf8) }
  }

  func writeFile(_ value: String) {
    guard let file else { return }
    try? FileManager.default.createDirectory(
      at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
    try? Data(value.utf8).write(to: file, options: .atomic)
  }

  func reset() {
    KeychainItem.allCases.forEach { SecItemDelete(query($0) as CFDictionary) }
    if let file { try? FileManager.default.removeItem(at: file) }
  }
}
