import UIKit

/// Tells its owner when the screen capture state may have changed.
///
/// "Captured" means recorded or mirrored, for example with AirPlay. iOS does not
/// say which one it is.
final class ScreenCaptureObserver {
  private let readState: () -> Bool
  private var observers: [NSObjectProtocol] = []

  /// Tests replace [readState], because they cannot start a real capture.
  init(readState: @escaping () -> Bool = { UIScreen.main.isCaptured }) {
    self.readState = readState
  }

  deinit {
    stop()
  }

  /// Calls [onUpdate] now, then on every possible change. It can repeat a value.
  func start(_ onUpdate: @escaping (Bool) -> Void) {
    stop()
    let names = [
      UIScreen.capturedDidChangeNotification,
      // A suspended app can miss the change, and a new scene needs its own cover.
      UIScene.willEnterForegroundNotification,
      UIScene.didActivateNotification,
      UIApplication.didBecomeActiveNotification,
    ]
    observers = names.map { name in
      NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) {
        [readState] _ in onUpdate(readState())
      }
    }
    onUpdate(readState())
  }

  func stop() {
    observers.forEach(NotificationCenter.default.removeObserver)
    observers = []
  }
}
