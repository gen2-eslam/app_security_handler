import UIKit

/// Puts a black window over the app while the screen is being captured.
///
/// The user sees the black window too. iOS has no public API that hides content
/// from the recording only.
final class ScreenRecordingCover {
  private let observer: ScreenCaptureObserver
  private(set) var windows: [UIWindow] = []

  init(observer: ScreenCaptureObserver = ScreenCaptureObserver()) {
    self.observer = observer
  }

  func setEnabled(_ enabled: Bool) {
    if enabled {
      observer.start { [weak self] captured in self?.update(captured) }
    } else {
      observer.stop()
      update(false)
    }
  }

  private func update(_ captured: Bool) {
    // Every scene, not only the active one: a recording is usually started from
    // Control Center, and the app is inactive at that moment.
    let scenes =
      captured
      ? UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene } : []

    windows.removeAll { window in
      if let scene = window.windowScene, scenes.contains(scene) { return false }
      window.isHidden = true
      return true
    }
    // The keyboard stays above every window of the app, so close it.
    scenes.flatMap(\.windows).forEach { $0.endEditing(true) }
    for scene in scenes where !windows.contains(where: { $0.windowScene === scene }) {
      windows.append(makeCoverWindow(for: scene))
    }
  }
}

/// A black window above everything the app shows.
func makeCoverWindow(for scene: UIWindowScene) -> UIWindow {
  let window = UIWindow(windowScene: scene)
  window.rootViewController = CoverViewController(
    covered: scene.windows.first { $0.isKeyWindow }?.rootViewController)
  // Above alerts.
  window.windowLevel = UIWindow.Level(rawValue: .greatestFiniteMagnitude)
  // Not makeKeyAndVisible: the app must keep its key window.
  window.isHidden = false
  return window
}

private final class CoverViewController: UIViewController {
  private weak var covered: UIViewController?

  init(covered: UIViewController?) {
    self.covered = covered
    super.init(nibName: nil, bundle: nil)
  }

  required init?(coder: NSCoder) {
    fatalError("init(coder:) is not supported")
  }

  /// iOS asks the top window, so pass on what the app allows.
  override var supportedInterfaceOrientations: UIInterfaceOrientationMask {
    covered?.supportedInterfaceOrientations ?? super.supportedInterfaceOrientations
  }

  override func viewDidLoad() {
    super.viewDidLoad()
    view.backgroundColor = .black
  }
}
