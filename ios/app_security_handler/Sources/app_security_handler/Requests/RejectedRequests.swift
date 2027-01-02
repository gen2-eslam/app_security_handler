import Flutter

/// What came from outside the app. The names are those of `RequestKind` in Dart.
public enum RequestKind: String, CaseIterable {
  /// A URL scheme or a universal link that opened the app.
  case deepLink

  /// A page that a web view wants to open.
  case webNavigation

  /// A message from JavaScript.
  case webMessage
}

/// Why a request was rejected. The names are those of `RejectionReason` in Dart, without
/// the ones that only Android needs.
public enum RejectionReason: String, CaseIterable {
  case malformed, tooLong, scheme, userInfo, host, port, path, fragment
  case unknownParameter, duplicateParameter, missingParameter, invalidParameter
  case mimeType, origin, message, other
}

/// Tells Dart what your own native code rejected, for `onRejectedRequest` and the callbacks.
///
/// It only reports. Your code has to stop the request itself.
public enum RejectedRequests {
  /// Call it from any thread, also before Flutter has started. It takes no value from the
  /// request, so that none can end up in a log.
  public static func report(_ kind: RequestKind, reasons: Set<RejectionReason>) {
    // Dart needs a reason.
    let names = reasons.isEmpty ? [RejectionReason.other.rawValue] : reasons.map(\.rawValue).sorted()
    let event: [String: Any] = ["kind": kind.rawValue, "reasons": names]
    if Thread.isMainThread {
      RejectedRequestHub.shared.add(event)
    } else {
      DispatchQueue.main.async { RejectedRequestHub.shared.add(event) }
    }
  }
}

/// Keeps the first reports until Dart listens, and then sends new ones to every engine that
/// listens. Use it only on the main thread.
final class RejectedRequestHub {
  static let shared = RejectedRequestHub()

  /// Someone can send many requests before Dart listens. Later ones must not push out
  /// the first.
  static let limit = 20

  private var waiting: [[String: Any]] = []
  private var listeners: [ObjectIdentifier: FlutterEventSink] = [:]

  func add(_ event: [String: Any]) {
    if listeners.isEmpty {
      if waiting.count < Self.limit { waiting.append(event) }
    } else {
      listeners.values.forEach { $0(event) }
    }
  }

  func listen(_ id: ObjectIdentifier, _ sink: @escaping FlutterEventSink) {
    listeners[id] = sink
    let events = waiting
    waiting = []
    events.forEach(sink)
  }

  func stop(_ id: ObjectIdentifier) {
    listeners[id] = nil
  }
}

/// The reports for one engine.
final class RejectedRequestStream: NSObject, FlutterStreamHandler {
  private let hub: RejectedRequestHub

  init(hub: RejectedRequestHub = .shared) {
    self.hub = hub
  }

  func onListen(
    withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink
  ) -> FlutterError? {
    hub.listen(ObjectIdentifier(self), events)
    return nil
  }

  func onCancel(withArguments arguments: Any?) -> FlutterError? {
    stop()
    return nil
  }

  func stop() {
    hub.stop(ObjectIdentifier(self))
  }
}
