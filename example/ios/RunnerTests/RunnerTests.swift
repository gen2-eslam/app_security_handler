import Flutter
import LocalAuthentication
import UIKit
import XCTest

@testable import app_security_handler

final class VpnDetectorTests: XCTestCase {
  private func evaluate(_ interfaces: String...) -> DetectionResult {
    let scoped = Dictionary(uniqueKeysWithValues: interfaces.map { ($0, [String: Any]()) })
    return VpnDetector.evaluate(["__SCOPED__": scoped])
  }

  func testActiveForEachTunnelType() {
    for name in ["utun4", "ipsec0", "ppp0", "tun0", "tap0"] {
      XCTAssertEqual(
        evaluate("en0", name), DetectionResult(state: .active, details: [name]))
    }
  }

  func testInactiveForNormalInterfaces() {
    XCTAssertEqual(evaluate("en0", "pdp_ip0"), DetectionResult(state: .inactive))
  }

  func testUnknownWithoutScopedSettings() {
    XCTAssertEqual(VpnDetector.evaluate(nil).state, .unknown)
    XCTAssertEqual(VpnDetector.evaluate(["HTTPEnable": 0]).state, .unknown)
  }
}

final class PasscodeDetectorTests: XCTestCase {
  private func evaluateFailure(domain: String = LAError.errorDomain, code: LAError.Code)
    -> DetectionState
  {
    PasscodeDetector.evaluate(
      canEvaluate: false, error: NSError(domain: domain, code: code.rawValue)
    ).state
  }

  func testActiveWhenThePolicyCanBeEvaluated() {
    XCTAssertEqual(PasscodeDetector.evaluate(canEvaluate: true, error: nil).state, .active)
  }

  func testInactiveOnlyWhenThePasscodeIsNotSet() {
    XCTAssertEqual(evaluateFailure(code: .passcodeNotSet), .inactive)
  }

  func testUnknownForAnyOtherFailure() {
    XCTAssertEqual(evaluateFailure(code: .notInteractive), .unknown)
    XCTAssertEqual(evaluateFailure(domain: "other", code: .passcodeNotSet), .unknown)
    XCTAssertEqual(PasscodeDetector.evaluate(canEvaluate: false, error: nil).state, .unknown)
  }
}

final class DevModeTests: XCTestCase {
  func testIsUnknownBecauseIosHasNoApiForIt() {
    var answer: [String: Any]?
    AppSecurityHandlerPlugin(detectors: []).handle(
      FlutterMethodCall(methodName: "check", arguments: "devMode")
    ) { answer = $0 as? [String: Any] }
    XCTAssertEqual(answer?["state"] as? String, "unknown")
  }
}

final class ScreenshotDetectorTests: XCTestCase {
  func testReportsEachScreenshotUntilCancelled() {
    let detector = ScreenshotDetector()
    var events: [String] = []
    let post = {
      NotificationCenter.default.post(
        name: UIApplication.userDidTakeScreenshotNotification, object: nil)
    }

    _ = detector.onListen(withArguments: nil) { events.append($0 as? String ?? "") }
    post()
    post()
    XCTAssertEqual(events, ["taken", "taken"])

    _ = detector.onCancel(withArguments: nil)
    post()
    XCTAssertEqual(events.count, 2)
  }
}

final class ScreenRecordingTests: XCTestCase {
  private var captured = false

  private func makeObserver() -> ScreenCaptureObserver {
    ScreenCaptureObserver(readState: { [unowned self] in captured })
  }

  private func setCaptured(_ value: Bool) {
    captured = value
    NotificationCenter.default.post(
      name: UIScreen.capturedDidChangeNotification, object: nil)
  }

  func testDetectorReportsTheCurrentStateThenChangesUntilCancelled() {
    let detector = ScreenRecordingDetector(observer: makeObserver())
    var events: [String] = []
    captured = true

    _ = detector.onListen(withArguments: nil) { events.append($0 as? String ?? "") }
    setCaptured(true)
    setCaptured(false)
    XCTAssertEqual(events, ["recording", "notRecording"])

    _ = detector.onCancel(withArguments: nil)
    setCaptured(true)
    XCTAssertEqual(events.count, 2)
  }

  func testCoverFollowsTheRecording() throws {
    let cover = ScreenRecordingCover(observer: makeObserver())
    defer { cover.setEnabled(false) }
    let keyWindow = UIApplication.shared.connectedScenes
      .compactMap { ($0 as? UIWindowScene)?.keyWindow }.first

    cover.setEnabled(true)
    XCTAssertTrue(cover.windows.isEmpty)

    setCaptured(true)
    setCaptured(true)
    XCTAssertEqual(cover.windows.count, UIApplication.shared.connectedScenes.count)
    let window = try XCTUnwrap(cover.windows.first)
    XCTAssertFalse(window.isHidden)
    XCTAssertFalse(window.isKeyWindow)
    XCTAssertEqual(window.windowScene?.keyWindow, keyWindow)
    XCTAssertGreaterThan(window.windowLevel, .alert)
    XCTAssertEqual(window.rootViewController?.view.backgroundColor, .black)

    setCaptured(false)
    XCTAssertTrue(cover.windows.isEmpty)
    XCTAssertTrue(window.isHidden)
  }

  func testCoverClosesTheKeyboard() throws {
    let root = try XCTUnwrap(
      UIApplication.shared.connectedScenes
        .compactMap { ($0 as? UIWindowScene)?.keyWindow }.first?.rootViewController)
    let field = UITextField()
    root.view.addSubview(field)
    defer { field.removeFromSuperview() }
    XCTAssertTrue(field.becomeFirstResponder())

    let cover = ScreenRecordingCover(observer: makeObserver())
    defer { cover.setEnabled(false) }
    cover.setEnabled(true)
    XCTAssertTrue(field.isFirstResponder)
    setCaptured(true)
    XCTAssertFalse(field.isFirstResponder)
  }

  func testCoverCanBeSwitchedDuringARecording() {
    let cover = ScreenRecordingCover(observer: makeObserver())
    captured = true
    cover.setEnabled(true)
    XCTAssertFalse(cover.windows.isEmpty)
    cover.setEnabled(false)
    XCTAssertTrue(cover.windows.isEmpty)
    setCaptured(true)
    XCTAssertTrue(cover.windows.isEmpty)
  }
}
