import Flutter

/// Passes calls from Dart to the detectors. It holds no detection logic.
public class AppSecurityHandlerPlugin: NSObject, FlutterPlugin {
  private static let channelName = "app_security_handler"

  private let detectors: [String: ThreatDetector]
  // Register new screen protections in ScreenProtections.
  private let protections = ScreenProtections()
  private let threats = ThreatChecks()
  private let rejectedRequests = RejectedRequestStream()
  @MainActor private lazy var appAttest = AppAttest()

  init(detectors: [ThreatDetector]) {
    self.detectors = Dictionary(uniqueKeysWithValues: detectors.map { ($0.id, $0) })
  }

  public static func register(with registrar: FlutterPluginRegistrar) {
    // Register new detectors here.
    let detectors: [ThreatDetector] = [VpnDetector(), PasscodeDetector()]

    let channel = FlutterMethodChannel(
      name: channelName, binaryMessenger: registrar.messenger())
    let plugin = AppSecurityHandlerPlugin(detectors: detectors)
    registrar.addMethodCallDelegate(plugin, channel: channel)
    // Flutter only calls detachFromEngine on a published plugin.
    registrar.publish(plugin)

    for case let detector as ObservableThreatDetector in detectors {
      FlutterEventChannel(
        name: "\(channelName)/\(detector.id)", binaryMessenger: registrar.messenger()
      ).setStreamHandler(DetectorStreamHandler(detector))
    }

    FlutterEventChannel(
      name: "\(channelName)/screenshot", binaryMessenger: registrar.messenger()
    ).setStreamHandler(ScreenshotDetector())

    FlutterEventChannel(
      name: "\(channelName)/screenRecording", binaryMessenger: registrar.messenger()
    ).setStreamHandler(ScreenRecordingDetector())

    FlutterEventChannel(
      name: "\(channelName)/rejected_requests", binaryMessenger: registrar.messenger()
    ).setStreamHandler(plugin.rejectedRequests)
  }

  public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    if call.method == "setProtection" {
      let arguments = call.arguments as? [String: Any]
      result(
        protections.setEnabled(
          arguments?["id"] as? String ?? "", arguments?["enabled"] as? Bool == true))
      return
    }
    if call.method == "isProtected" {
      result(protections.isActive(call.arguments as? String ?? ""))
      return
    }
    if call.method == "copySensitive" {
      let arguments = call.arguments as? [String: Any]
      let milliseconds = arguments?["clearAfterMs"] as? Int ?? 0
      SensitiveClipboard.copy(
        arguments?["text"] as? String ?? "", clearAfter: Double(milliseconds) / 1000)
      result(nil)
      return
    }
    if call.method == "check", call.arguments as? String == "devMode" {
      // iOS has no public API for this, so tell Dart that the answer is not known.
      result(DetectionResult(state: .unknown).asMap)
      return
    }
    if call.method == "checkThreat" {
      let arguments = call.arguments as? [String: Any]
      // Register new threat checks in ThreatChecks.
      threats.check(
        arguments?["id"] as? String ?? "", config: arguments?["config"] as? [String: Any] ?? [:]
      ) { result($0.asMap) }
      return
    }
    if call.method == "requestIntegrityProof" {
      let arguments = call.arguments as? [String: Any]
      let challenge = arguments?["challenge"] as? String ?? ""
      let needsSavedKey = arguments?["needsSavedKey"] as? Bool == true
      Task { @MainActor in
        do {
          let proof = try await appAttest.proof(for: challenge, needsSavedKey: needsSavedKey)
          result(proof.asMap)
        } catch is AppAttest.NoSavedKey {
          result(FlutterError(code: "appAttestNoKey", message: nil, details: nil))
        } catch {
          let error = error as NSError
          result(
            FlutterError(
              code: "appAttest", message: "\(error.domain) \(error.code)", details: nil))
        }
      }
      return
    }
    if call.method == "setAppAttestKeyAccepted" {
      let arguments = call.arguments as? [String: Any]
      let keyId = arguments?["keyId"] as? String ?? ""
      let isAccepted = arguments?["accepted"] as? Bool == true
      Task { @MainActor in
        appAttest.setKey(keyId, accepted: isAccepted)
        result(nil)
      }
      return
    }
    if call.method == "trustCurrentDevice" {
      threats.trustCurrentDevice { result(nil) }
      return
    }
    guard call.method == "check",
      let id = call.arguments as? String,
      let detector = detectors[id]
    else {
      result(FlutterMethodNotImplemented)
      return
    }
    result(detector.check().asMap)
  }

  public func detachFromEngine(for registrar: FlutterPluginRegistrar) {
    protections.turnOffAll()
    rejectedRequests.stop()
  }
}

private final class DetectorStreamHandler: NSObject, FlutterStreamHandler {
  private let detector: ObservableThreatDetector

  init(_ detector: ObservableThreatDetector) {
    self.detector = detector
  }

  func onListen(
    withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink
  ) -> FlutterError? {
    detector.start { events($0.asMap) }
    return nil
  }

  func onCancel(withArguments arguments: Any?) -> FlutterError? {
    detector.stop()
    return nil
  }
}
