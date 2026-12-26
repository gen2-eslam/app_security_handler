import UIKit

/// Puts a black window over the app while it is not active, so that the app
/// switcher does not show the content.
final class AppSwitcherCover {
  private var observers: [NSObjectProtocol] = []
  private(set) var windows: [UIWindow] = []

  deinit {
    setEnabled(false)
  }

  func setEnabled(_ enabled: Bool) {
    observers.forEach(NotificationCenter.default.removeObserver)
    observers = []
    guard enabled else {
      windows.forEach { $0.isHidden = true }
      windows = []
      return
    }
    observe(UIScene.willDeactivateNotification) { [weak self] in self?.cover($0) }
    // Already inactive, for example when the user leaves from a system dialog.
    observe(UIScene.didEnterBackgroundNotification) { [weak self] in self?.cover($0) }
    observe(UIScene.didActivateNotification) { [weak self] in self?.uncover($0) }
    observe(UIScene.didDisconnectNotification) { [weak self] in self?.uncover($0) }
  }

  private func observe(_ name: Notification.Name, _ action: @escaping (UIWindowScene) -> Void) {
    observers.append(
      NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) {
        if let scene = $0.object as? UIWindowScene { action(scene) }
      })
  }

  private func cover(_ scene: UIWindowScene) {
    guard !windows.contains(where: { $0.windowScene === scene }) else { return }
    windows.append(makeCoverWindow(for: scene))
  }

  private func uncover(_ scene: UIWindowScene) {
    windows.removeAll { window in
      guard window.windowScene === scene || window.windowScene == nil else { return false }
      window.isHidden = true
      return true
    }
  }
}
