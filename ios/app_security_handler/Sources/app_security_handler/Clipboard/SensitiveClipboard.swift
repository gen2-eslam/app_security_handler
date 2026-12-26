import UIKit
import UniformTypeIdentifiers

enum SensitiveClipboard {
  /// iOS removes the text on time, also when the app is closed, and does not send
  /// it to the user's other devices.
  static func copy(
    _ text: String, clearAfter seconds: TimeInterval, to pasteboard: UIPasteboard = .general
  ) {
    pasteboard.setItems(
      [[UTType.utf8PlainText.identifier: text]],
      options: [.localOnly: true, .expirationDate: Date(timeIntervalSinceNow: seconds)])
  }
}
