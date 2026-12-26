import UIKit

/// Hides the app from screenshots and recordings by drawing it inside a secure
/// text field, which iOS leaves out of every capture.
///
/// Apple does not document this use. It depends on the layers inside
/// `UITextField`, so an iOS update can stop it without an error.
final class SecureFieldBlocker {
  private struct Protection {
    let window: UIWindow
    let field: UITextField
    let secureLayer: CALayer

    /// False after UIKit moved the window's layer back, for example because the
    /// window was hidden and shown again.
    var isInPlace: Bool { window.layer.superlayer === secureLayer }
  }

  private var protections: [Protection] = []
  private var observer: NSObjectProtocol?

  /// Whether a window is protected now.
  var isActive: Bool { protections.contains(where: \.isInPlace) }

  deinit {
    _ = setEnabled(false)
  }

  /// Returns whether a window is protected now.
  func setEnabled(_ enabled: Bool) -> Bool {
    observer.map(NotificationCenter.default.removeObserver)
    observer = nil
    guard enabled else {
      protections.forEach(remove)
      protections = []
      return false
    }
    // A window that appears later needs protection too.
    observer = NotificationCenter.default.addObserver(
      forName: UIScene.didActivateNotification, object: nil, queue: .main
    ) { [weak self] _ in self?.protectWindows() }
    protectWindows()
    return !protections.isEmpty
  }

  private func protectWindows() {
    protections.removeAll { protection in
      if protection.isInPlace { return false }
      remove(protection)
      return true
    }
    let windows = UIApplication.shared.connectedScenes
      .compactMap { $0 as? UIWindowScene }
      .flatMap(\.windows)
      .filter { $0.windowLevel == .normal }
    for window in windows where !protections.contains(where: { $0.window === window }) {
      if let protection = protect(window) { protections.append(protection) }
    }
  }

  private func protect(_ window: UIWindow) -> Protection? {
    // Only the layers move. The field stays out of the view hierarchy, so it
    // cannot take touches or focus.
    let field = UITextField()
    field.isSecureTextEntry = true
    guard let parent = window.layer.superlayer,
      let secureLayer = field.layer.sublayers?.first
    else { return nil }
    parent.insertSublayer(field.layer, below: window.layer)
    secureLayer.addSublayer(window.layer)
    return Protection(window: window, field: field, secureLayer: secureLayer)
  }

  private func remove(_ protection: Protection) {
    let fieldLayer = protection.field.layer
    if protection.isInPlace, let parent = fieldLayer.superlayer {
      parent.insertSublayer(protection.window.layer, above: fieldLayer)
    }
    fieldLayer.removeFromSuperlayer()
  }
}
