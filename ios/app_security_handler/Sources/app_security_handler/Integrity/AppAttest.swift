import CryptoKit
import DeviceCheck

/// The part of `DCAppAttestService` that is used. Tests replace it.
protocol AttestService {
  var isSupported: Bool { get }
  func generateKey() async throws -> String
  func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data
  func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data
}

extension DCAppAttestService: AttestService {}

/// Proves with App Attest that this is the real app, for the app's server.
///
/// One key is registered with the server and then signs each challenge.
@MainActor
final class AppAttest {
  struct Proof: Equatable {
    /// Whether the server has to save the key.
    let isNewKey: Bool
    let keyId: String
    let object: Data

    var asMap: [String: Any] {
      [
        "type": isNewKey ? "appAttestKey" : "appAttestAssertion",
        "keyId": keyId,
        "token": object.base64EncodedString(),
      ]
    }
  }

  struct SavedKey: Codable, Equatable {
    let id: String
    var isAccepted: Bool
  }

  private let service: AttestService
  private let file: URL?

  init(service: AttestService = DCAppAttestService.shared, file: URL? = AppAttest.defaultFile) {
    self.service = service
    self.file = file
  }

  /// The server has no key of this app yet.
  struct NoSavedKey: Error {}

  /// With `needsSavedKey`, only a key that the server has signs, and there is no new one.
  func proof(for challenge: String, needsSavedKey: Bool = false) async throws -> Proof {
    guard service.isSupported else { throw DCError(.featureUnsupported) }
    let hash = Data(SHA256.hash(data: Data(challenge.utf8)))

    if let key = savedKey, key.isAccepted {
      do {
        let object = try await service.generateAssertion(key.id, clientDataHash: hash)
        return Proof(isNewKey: false, keyId: key.id, object: object)
      } catch DCError.invalidKey {
        // The key is gone, so register a new one.
        if savedKey?.id == key.id { savedKey = nil }
      }
    }
    if needsSavedKey { throw NoSavedKey() }

    if let key = savedKey {
      // Apple could not be reached, or the server did not answer.
      do {
        return try await attest(key.id, hash)
      } catch DCError.invalidKey {
        // Apple attests a key only once.
      }
    }
    let id = try await service.generateKey()
    savedKey = SavedKey(id: id, isAccepted: false)
    return try await attest(id, hash)
  }

  /// Call it with the server's answer.
  func setKey(_ id: String, accepted: Bool) {
    // A late answer must not replace or remove a newer key.
    if let savedKey, savedKey.id != id { return }
    savedKey = accepted ? SavedKey(id: id, isAccepted: true) : nil
  }

  private func attest(_ id: String, _ hash: Data) async throws -> Proof {
    do {
      let object = try await service.attestKey(id, clientDataHash: hash)
      return Proof(isNewKey: true, keyId: id, object: object)
    } catch {
      // Apple asks to try again later with the same key only in this case.
      if (error as? DCError)?.code != .serverUnavailable { savedKey = nil }
      throw error
    }
  }

  // A file and not the Keychain: like the key, it is gone after a reinstall.
  private(set) var savedKey: SavedKey? {
    get {
      file.flatMap { try? Data(contentsOf: $0) }
        .flatMap { try? JSONDecoder().decode(SavedKey.self, from: $0) }
    }
    set {
      guard var file else { return }
      guard let newValue, let data = try? JSONEncoder().encode(newValue) else {
        try? FileManager.default.removeItem(at: file)
        return
      }
      try? FileManager.default.createDirectory(
        at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
      try? data.write(to: file, options: .atomic)
      // The key does not move to another device with a backup.
      var values = URLResourceValues()
      values.isExcludedFromBackup = true
      try? file.setResourceValues(values)
    }
  }

  nonisolated static var defaultFile: URL? {
    FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
      .appendingPathComponent("app_security_handler_attest_key")
  }
}
