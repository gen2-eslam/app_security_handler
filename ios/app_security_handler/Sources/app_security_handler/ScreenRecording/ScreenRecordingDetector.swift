import Flutter

/// Reports whether the screen is being captured, starting with the current state.
final class ScreenRecordingDetector: NSObject, FlutterStreamHandler {
  private let observer: ScreenCaptureObserver

  init(observer: ScreenCaptureObserver = ScreenCaptureObserver()) {
    self.observer = observer
  }

  func onListen(
    withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink
  ) -> FlutterError? {
    var last: Bool?
    observer.start { captured in
      guard captured != last else { return }
      last = captured
      events(captured ? "recording" : "notRecording")
    }
    return nil
  }

  func onCancel(withArguments arguments: Any?) -> FlutterError? {
    observer.stop()
    return nil
  }
}
