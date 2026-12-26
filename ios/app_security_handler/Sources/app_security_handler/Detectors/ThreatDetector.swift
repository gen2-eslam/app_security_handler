/// One kind of threat check. Add a new check by adding a new implementation.
protocol ThreatDetector: AnyObject {
  /// The name Dart uses to ask for this check.
  var id: String { get }

  func check() -> DetectionResult
}

/// A check that can also report changes as they happen.
protocol ObservableThreatDetector: ThreatDetector {
  /// Reports the current result, then every change, on the main thread.
  func start(onResult: @escaping (DetectionResult) -> Void)

  func stop()
}

enum DetectionState: String {
  case active
  case inactive

  /// The check could not run. Never report this as `inactive`.
  case unknown
}

struct DetectionResult: Equatable {
  let state: DetectionState
  var details: [String] = []

  var asMap: [String: Any] { ["state": state.rawValue, "details": details] }
}
