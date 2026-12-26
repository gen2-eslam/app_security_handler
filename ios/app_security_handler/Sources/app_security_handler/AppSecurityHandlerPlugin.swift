import Flutter

/// Passes calls from Dart to the detectors. It holds no detection logic.
public class AppSecurityHandlerPlugin: NSObject, FlutterPlugin {
  private static let channelName = "app_security_handler"

  private let detectors: [String: ThreatDetector]
  private let screenRecordingCover = ScreenRecordingCover()
  private let secureFieldBlocker = SecureFieldBlocker()
  private let appSwitcherCover = AppSwitcherCover()
  private let threats = ThreatChecks()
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
  }

  public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    if call.method == "setScreenshotBlocking" {
      // iOS has no public API for this, so nothing is blocked unless the app
      // accepts the undocumented way.
      let arguments = call.arguments as? [String: Bool]
      result(
        secureFieldBlocker.setEnabled(
          arguments?["enabled"] == true && arguments?["iosSecureField"] == true))
      return
    }
    if call.method == "setScreenRecordingCover" {
      screenRecordingCover.setEnabled(call.arguments as? Bool == true)
      result(true)
      return
    }
    if call.method == "setThirdPartyKeyboardBlocking" {
      let isEnabled = call.arguments as? Bool == true
      Task { @MainActor in result(KeyboardBlocker.setEnabled(isEnabled)) }
      return
    }
    if call.method == "setAppSwitcherCover" {
      let isEnabled = call.arguments as? Bool == true
      appSwitcherCover.setEnabled(isEnabled)
      result(isEnabled)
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
    if call.method == "isScreenshotBlocked" {
      result(secureFieldBlocker.isActive)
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
      Task { @MainActor in
        do {
          result(try await appAttest.proof(for: challenge).asMap)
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
    screenRecordingCover.setEnabled(false)
    _ = secureFieldBlocker.setEnabled(false)
    appSwitcherCover.setEnabled(false)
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
