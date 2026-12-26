import Flutter
import UIKit

/// Reports each screenshot, after the user has taken it.
///
/// iOS has no public API that blocks a screenshot. See `SecureFieldBlocker`.
final class ScreenshotDetector: NSObject, FlutterStreamHandler {
  private var observer: NSObjectProtocol?

  func onListen(
    withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink
  ) -> FlutterError? {
    stop()
    observer = NotificationCenter.default.addObserver(
      forName: UIApplication.userDidTakeScreenshotNotification, object: nil, queue: .main
    ) { _ in events("taken") }
    return nil
  }

  func onCancel(withArguments arguments: Any?) -> FlutterError? {
    stop()
    return nil
  }

  private func stop() {
    observer.map(NotificationCenter.default.removeObserver)
    observer = nil
  }
}
