import DeviceCheck
import Flutter
import LocalAuthentication
import UIKit
import XCTest

@testable import app_security_handler
@testable import app_security_handler_native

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

final class SecureFieldBlockerTests: XCTestCase {
  private func appWindow() throws -> UIWindow {
    try XCTUnwrap(
      UIApplication.shared.connectedScenes
        .compactMap { ($0 as? UIWindowScene)?.keyWindow }.first)
  }

  func testMovesTheWindowIntoALayerThatCapturesLeaveOut() throws {
    let window = try appWindow()
    let parent = try XCTUnwrap(window.layer.superlayer)
    let siblings = parent.sublayers
    let blocker = SecureFieldBlocker()

    XCTAssertTrue(blocker.setEnabled(true))
    let secureLayer = try XCTUnwrap(window.layer.superlayer)
    // The private flag iOS sets on content that captures leave out. If this
    // fails on a new iOS version, the block no longer works there.
    XCTAssertNotEqual(secureLayer.value(forKey: "disableUpdateMask") as? Int, 0)
    XCTAssertEqual(window.convert(CGPoint(x: 5, y: 9), to: nil), CGPoint(x: 5, y: 9))

    XCTAssertTrue(blocker.setEnabled(true))
    XCTAssertTrue(window.layer.superlayer === secureLayer)

    XCTAssertFalse(blocker.setEnabled(false))
    XCTAssertTrue(window.layer.superlayer === parent)
    XCTAssertEqual(parent.sublayers, siblings)
  }

  func testProtectsAgainAfterTheWindowWasMovedBack() throws {
    let window = try appWindow()
    let parent = try XCTUnwrap(window.layer.superlayer)
    let blocker = SecureFieldBlocker()
    defer { _ = blocker.setEnabled(false) }
    XCTAssertTrue(blocker.setEnabled(true))
    parent.addSublayer(window.layer)
    NotificationCenter.default.post(name: UIScene.didActivateNotification, object: nil)
    XCTAssertFalse(window.layer.superlayer === parent)
  }
}

final class ThreatDetectorTests: XCTestCase {
  private func probe(
    files: Set<String> = [], libraries: [String] = ["/usr/lib/libSystem.B.dylib"],
    writable: Bool = false, port: UInt16? = nil, hidden: Set<String> = [],
    threads: [String] = ["com.apple.uikit.eventfetch-thread"], covered: Bool? = false,
    writableSystem: Bool? = false
  ) -> ProcessProbe {
    ProcessProbe(
      exists: { files.contains($0) },
      existsInLibrary: { files.contains($0) && !hidden.contains($0) }, loadedLibraries: { libraries },
      hiddenLibraries: { [] }, threadNames: { threads }, isSystemWritable: { writableSystem },
      isLibraryFolderCovered: { covered }, modifiedCode: { [] }, changedFunctions: { [] }, canWriteOutsideSandbox: { writable },
      isLocalPortOpen: { $0 == port })
  }

  func testJailbreak() {
    let check = { JailbreakDetector(probe: $0, onSimulator: false).check() }
    XCTAssertEqual(check(probe()).state, .inactive)
    XCTAssertEqual(check(probe(files: ["/var/jb"])).details, ["file:/var/jb"])
    XCTAssertEqual(
      check(probe(files: ["/var/jb", "/bin/bash"], hidden: ["/var/jb"])).details,
      ["hidden:/var/jb", "file:/bin/bash"])
    XCTAssertEqual(check(probe(files: ["/cores/binpack"])).details, ["file:/cores/binpack"])
    XCTAssertEqual(
      check(probe(libraries: ["/private/preboot/1A/jb/a.dylib", "/var/jb/usr/lib/a.dylib"])).details,
      ["library:/var/jb"])
    XCTAssertEqual(
      check(
        probe(libraries: [
          "/private/var/containers/Bundle/Application/.jbroot-1A2B3C4D5E6F7A8B/usr/lib/a.dylib"
        ])
      ).details, ["library:.jbroot"])
    XCTAssertEqual(check(probe(writable: true)).details, ["sandbox"])
    XCTAssertEqual(check(probe(covered: true)).details, ["mount:/usr/lib"])
    XCTAssertEqual(check(probe(writableSystem: true)).details, ["volume:writable"])
    for unread in [probe(covered: nil), probe(writableSystem: nil)] {
      XCTAssertEqual(check(unread), DetectionResult(state: .unknown, details: ["noMounts"]))
    }
    XCTAssertEqual(check(probe(files: ["/var/jb"], covered: nil)).details, ["file:/var/jb"])
    XCTAssertEqual(JailbreakDetector(onSimulator: true).check().state, .unknown)
    // Every Mac has this file.
    XCTAssertEqual(
      JailbreakDetector(probe: probe(files: ["/bin/bash"]), onSimulator: false, onMac: true)
        .check(), DetectionResult(state: .unknown, details: ["mac"]))
  }

  func testDirectCallsAgreeWithTheSystemLibrary() {
    let probe = ProcessProbe()
    for path in ["/", "/usr/lib", Bundle.main.bundlePath, "/missing", "", "/usr/lib/missing/a"] {
      XCTAssertEqual(probe.exists(path), access(path, F_OK) == 0, path)
    }
    XCTAssertTrue(probe.exists("/"))
    XCTAssertFalse(probe.exists("/missing"))
  }

  func testHooks() {
    XCTAssertEqual(HookDetector(probe: probe()).check().state, .inactive)
    XCTAssertEqual(
      HookDetector(probe: probe(libraries: ["/tmp/FridaGadget.dylib"])).check().details,
      ["library:frida"])
    let folder = "/var/containers/Bundle/Application/1A2B/Friday.app"
    let inApp = { (path: String) in
      HookDetector(probe: self.probe(libraries: ["/private\(folder)/\(path)"]), appFolder: folder)
        .check()
    }
    for path in [
      "Friday", "Frameworks/Substitutes.framework/Substitutes",
      "Frameworks/FridaKitchen.framework/FridaKitchen",
      "Frameworks/PlayerSubstitute.framework/PlayerSubstitute",
    ] {
      XCTAssertEqual(inApp(path).state, .inactive, path)
    }
    // The name of the app itself says nothing either.
    let honest = "/var/containers/Bundle/Application/1A2B/Frida Kahlo.app"
    XCTAssertEqual(
      HookDetector(
        probe: probe(libraries: [
          "\(honest)/Frida Kahlo", "\(honest)/Frameworks/Flutter.framework/Flutter",
        ]), appFolder: "/private\(honest)"
      ).check().state, .inactive)
    for (path, name) in [
      ("Frameworks/FridaGadget.dylib", "frida"),
      ("Frameworks/FridaGadget.framework/FridaGadget", "frida"),
      ("Frameworks/MobileSubstrate.dylib", "mobilesubstrate"),
      ("libsubstitute.dylib", "substitute"), ("libellekit.dylib", "ellekit"),
    ] {
      XCTAssertEqual(inApp(path).details, ["library:\(name)"], path)
    }
    XCTAssertEqual(
      HookDetector(
        probe: probe(libraries: ["/var/jb/usr/lib/libsubstitute.2.dylib"]), appFolder: folder
      ).check().details, ["library:substitute"])
    // Other names, but from the folders of a jailbreak.
    XCTAssertEqual(
      HookDetector(
        probe: probe(libraries: [
          "/usr/lib/libSystem.B.dylib", "/var/jb/usr/lib/a.dylib", "/private/var/jb/usr/lib/a.dylib",
          "/var/jb/usr/lib/libellekit.dylib", "/private/preboot/1A/x/b.dylib",
        ]), appFolder: folder
      ).check().details, ["library:ellekit", "library:a.dylib", "library:b.dylib"])
    XCTAssertEqual(
      HookDetector(
        probe: probe(libraries: [
          "/private/preboot/Cryptexes/OS/usr/lib/libobjc.A.dylib",
          "/Developer/usr/lib/libMainThreadChecker.dylib", "\(folder)/Frameworks/a.dylib",
        ]), appFolder: folder
      ).check().state, .inactive)
    XCTAssertEqual(HookDetector(probe: probe(port: 27042)).check().details, ["port:27042"])
    XCTAssertEqual(
      HookDetector(probe: probe(threads: ["gum-js-loop"])).check().details,
      ["thread:gum-js-loop"])
    var hiding = probe()
    hiding.hiddenLibraries = { ["tweak.dylib"] }
    XCTAssertEqual(HookDetector(probe: hiding).check().details, ["hidden:tweak.dylib"])
  }

  func testReadsTheRealProcess() {
    let probe = ProcessProbe()
    XCTAssertEqual(probe.hiddenLibraries(), [])
    XCTAssertEqual(probe.isSystemWritable(), false)
    XCTAssertEqual(probe.isLibraryFolderCovered(), false)
    let done = expectation(description: "read the names")
    Thread.detachNewThread {
      pthread_setname_np("gum-js-loop")
      XCTAssertEqual(probe.threadNames()?.contains("gum-js-loop"), true)
      done.fulfill()
    }
    wait(for: [done], timeout: 5)
  }

  func testDebugger() {
    let check = { (flags: Int32?, isAllowed: Bool?) in
      DebuggerDetector(readFlags: { flags }, acceptsChangedCode: { isAllowed }).check()
    }
    XCTAssertEqual(check(0, false).state, .inactive)
    XCTAssertEqual(check(P_TRACED | 1, false).details, ["native"])
    XCTAssertEqual(check(0, true).details, ["changedCodeAllowed"])
    XCTAssertEqual(check(nil, false), .unknown("noStatus"))
    XCTAssertEqual(check(0, nil), .unknown("noStatus"))
    XCTAssertEqual(check(P_TRACED, nil).details, ["native"])
    var flags: UInt32 = 0
    XCTAssertTrue(ash_signing_flags(&flags))
    // The process is valid.
    XCTAssertEqual(flags & 1, 1)
    XCTAssertNotNil(DebuggerDetector.processFlags())
  }

  func testTheKernelAndTheSystemLibraryAgreeOnTheProcess() throws {
    var direct: Int32 = 0
    XCTAssertTrue(ash_process_flags(&direct))
    var info = kinfo_proc()
    var size = MemoryLayout<kinfo_proc>.stride
    var name = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
    XCTAssertEqual(sysctl(&name, UInt32(name.count), &info, &size, nil, 0), 0)
    // Other flags can change between the two questions.
    XCTAssertEqual(direct & P_TRACED, info.kp_proc.p_flag & P_TRACED)
    XCTAssertNotEqual(direct & P_LP64, 0)
  }

  func testVirtualIPhone() {
    func check(
      files: Set<String> = [], board: String = "D73AP", virtual: Bool = false, gpu: Bool = true,
      onSimulator: Bool = false, onMac: Bool = false
    ) -> DetectionResult {
      SimulatorDetector(
        probe: HardwareProbe(
          exists: { files.contains($0) }, board: { board }, isVirtualMachine: { virtual },
          hasGPU: { gpu }),
        onSimulator: onSimulator, onMac: onMac
      ).check()
    }
    XCTAssertEqual(check().state, .inactive)
    // Only a sign of risk, which must not lock an app.
    XCTAssertEqual(
      check(files: ["/usr/libexec/corelliumd"]), .unknown("file:/usr/libexec/corelliumd"))
    XCTAssertEqual(check(board: "VPHONE600AP"), .unknown("board:VPHONE600AP"))
    XCTAssertEqual(check(virtual: true), .unknown("virtualMachine"))
    XCTAssertEqual(check(gpu: false), .unknown("noGpu"))
    XCTAssertEqual(
      check(gpu: false, onSimulator: true),
      DetectionResult(state: .active, details: ["simulator"]))
    XCTAssertEqual(check(virtual: true, onMac: true).state, .inactive)
    XCTAssertEqual(SimulatorDetector().check().details, ["simulator"])
    // The real questions get an answer.
    XCTAssertFalse(HardwareProbe().board().isEmpty)
    XCTAssertTrue(HardwareProbe().hasGPU())
  }

  func testAppIntegrity() {
    func check(
      _ config: [String: Any], team: String? = "A1B2C3D4E5", signature: Set<String>? = nil
    ) -> DetectionResult {
      AppIntegrityDetector(
        bundleId: "com.app", readTeamId: { team }, readSignature: { signature }
      ).check(config: config)
    }
    let expected: [String: Any] = ["iosBundleIds": ["com.app"], "iosTeamId": "A1B2C3D4E5"]
    XCTAssertEqual(check(expected).state, .inactive)
    XCTAssertEqual(check(expected, team: "ZZZZZZZZZZ").details, ["team:ZZZZZZZZZZ"])
    XCTAssertEqual(check(expected, team: nil).state, .unknown)
    XCTAssertEqual(check(expected, signature: ["A1B2C3D4E5"]).state, .inactive)
    // An old app, with another prefix in the Keychain.
    XCTAssertEqual(
      check(expected, team: "ZZZZZZZZZZ", signature: ["A1B2C3D4E5"]).state, .inactive)
    XCTAssertEqual(check(expected, team: nil, signature: ["A1B2C3D4E5"]).state, .inactive)
    XCTAssertEqual(
      check(expected, signature: ["", "A1B2C3D4E5", "ZZZZZZZZZZ"]).details,
      ["signature:none", "signature:ZZZZZZZZZZ"])
    XCTAssertEqual(check(["iosBundleIds": ["com.other"]]).details, ["bundle:com.app"])
    XCTAssertEqual(check(["iosTeamId": NSNull()]).state, .unknown)
    XCTAssertEqual(AppIntegrityDetector.teamId(fromGroup: "A1B2C3D4E5.com.app"), "A1B2C3D4E5")
    XCTAssertNil(AppIntegrityDetector.teamId(fromGroup: "com.app"))
  }

  func testStoreAndHardware() {
    XCTAssertEqual(
      UnofficialStoreDetector(hasProfile: { true }, onSimulator: false).check().details,
      ["provisioningProfile"])
    XCTAssertEqual(
      UnofficialStoreDetector(hasProfile: { false }, onSimulator: false).check().state, .inactive)
    XCTAssertEqual(
      UnofficialStoreDetector(
        hasProfile: { false }, exists: { $0.hasSuffix("/_TrollStore") }, onSimulator: false
      ).check().details, ["trollStore"])
    XCTAssertEqual(SecureHardwareDetector { false }.check().state, .active)
  }

  func testDeviceBindingFollowsTheKeychain() {
    let storage = FakeStorage()
    let check = { DeviceBindingDetector(storage: storage).check().state }
    XCTAssertEqual(check(), .inactive)
    XCTAssertEqual(check(), .inactive)

    // A reinstall removes the file and keeps the Keychain.
    storage.file = nil
    XCTAssertEqual(check(), .inactive)

    // A backup on another device brings the file and not the Keychain.
    storage.keychain = [:]
    XCTAssertEqual(check(), .active)
    XCTAssertEqual(check(), .active)
    storage.reset()
    XCTAssertEqual(check(), .inactive)

    storage.isLocked = true
    XCTAssertEqual(check(), .unknown)
  }

  func testDeviceIdNoticesAReinstall() {
    let storage = FakeStorage()
    let check = { id in DeviceIdDetector(storage: storage, readVendorId: { id }).check().state }
    XCTAssertEqual(check("a"), .inactive)
    XCTAssertEqual(check("a"), .inactive)
    XCTAssertEqual(check("b"), .active)
    XCTAssertEqual(check(nil), .unknown)
  }

  func testRealKeychainAndFile() {
    let storage = SystemDeviceStorage()
    storage.reset()
    defer { storage.reset() }
    XCTAssertEqual(storage.readKeychain(.device), .missing)
    XCTAssertTrue(storage.writeKeychain(.device, "x"))
    XCTAssertEqual(storage.readKeychain(.device), .value("x"))
    storage.writeFile("y")
    XCTAssertEqual(storage.readFile(), "y")
    storage.reset()
    XCTAssertEqual(storage.readKeychain(.device), .missing)
    XCTAssertNil(storage.readFile())
  }

  func testTrustingRemembersTheDeviceAtOnce() {
    let storage = FakeStorage()
    storage.file = "another device"
    let done = expectation(description: "trusted")
    ThreatChecks(storage: storage).trustCurrentDevice { done.fulfill() }
    waitForExpectations(timeout: 10)
    XCTAssertEqual(storage.file, storage.keychain[.device])
    XCTAssertNotNil(storage.keychain[.vendorId])
  }

  func testEveryCheckAnswersOnTheMainThread() {
    let checks = ThreatChecks(storage: FakeStorage())
    var states: [String: DetectionState] = [:]
    let ids = [
      "root", "hooks", "debugger", "emulator", "appIntegrity", "unofficialStore",
      "secureHardwareMissing", "deviceBinding", "deviceIdChanged", "bootloader",
    ]
    for id in ids {
      let answered = expectation(description: id)
      checks.check(id, config: [:]) { result in
        XCTAssertTrue(Thread.isMainThread)
        states[id] = result.state
        answered.fulfill()
      }
    }
    waitForExpectations(timeout: 10)
    XCTAssertEqual(states["emulator"], .active)
    XCTAssertEqual(states["hooks"], .inactive)
    XCTAssertEqual(states["deviceIdChanged"], .inactive)
    XCTAssertEqual(states["bootloader"], .unknown)
  }
}

final class OptionalFeatureTests: XCTestCase {
  func testOutdatedSystem() {
    func check(_ minimum: String?) -> DetectionResult {
      OutdatedSystemDetector(
        version: OperatingSystemVersion(majorVersion: 17, minorVersion: 4, patchVersion: 1)
      ).check(config: minimum.map { ["minimumIosVersion": $0] } ?? [:])
    }
    XCTAssertEqual(check(nil), .unknown("notConfigured"))
    for minimum in ["9", "17", "17.4", "17.4.1"] {
      XCTAssertEqual(check(minimum).state, .inactive, minimum)
    }
    for minimum in ["17.4.2", "17.10", "18"] {
      XCTAssertEqual(check(minimum).details, ["ios:17.4.1"], minimum)
    }
  }

  func testInsecureSettings() {
    func check(_ transport: [String: Any], accepted: [String] = []) -> [String] {
      InsecureSettingsDetector(info: ["NSAppTransportSecurity": transport])
        .check(config: ["acceptedSettings": accepted]).details
    }
    XCTAssertEqual(InsecureSettingsDetector(info: [:]).check().state, .inactive)
    XCTAssertEqual(
      InsecureSettingsDetector(info: ["UIFileSharingEnabled": true]).check().details,
      ["fileSharing"])
    XCTAssertEqual(check(["NSAllowsArbitraryLoads": true]), ["http"])
    XCTAssertEqual(check(["NSAllowsArbitraryLoads": true], accepted: ["http"]), [])
    XCTAssertEqual(
      check(["NSAllowsArbitraryLoads": true, "NSAllowsLocalNetworking": true]), [])
    XCTAssertEqual(
      check(["NSAllowsArbitraryLoads": true, "NSAllowsArbitraryLoadsInWebContent": true]),
      ["http:web"])
    let domains: [String: Any] = [
      "b.com": ["NSExceptionAllowsInsecureHTTPLoads": true],
      "a.com": ["NSExceptionAllowsInsecureHTTPLoads": true],
      "safe.com": ["NSIncludesSubdomains": true],
    ]
    XCTAssertEqual(
      check(["NSExceptionDomains": domains], accepted: ["http:a.com"]), ["http:b.com"])
    let old: [String: Any] = [
      "a.com": ["NSExceptionMinimumTLSVersion": "TLSv1.0"],
      "b.com": [
        "NSExceptionMinimumTLSVersion": "TLSv1.1", "NSExceptionAllowsInsecureHTTPLoads": true,
      ],
      "c.com": ["NSExceptionMinimumTLSVersion": "TLSv1.2"],
      "d.com": ["NSExceptionMinimumTLSVersion": "TLSv1.3"],
    ]
    XCTAssertEqual(
      check(["NSExceptionDomains": old]), ["tls:a.com", "http:b.com", "tls:b.com"])
    XCTAssertEqual(
      check(["NSExceptionDomains": old], accepted: ["tls:a.com", "http:b.com", "tls:b.com"]), [])
    // The example app has safe settings.
    XCTAssertEqual(InsecureSettingsDetector().check().state, .inactive)
  }

  func testTrafficInterception() {
    func check(_ settings: [String: Any]?) -> DetectionResult {
      TrafficInterceptionDetector(readSettings: { settings }).check()
    }
    XCTAssertEqual(check(nil).state, .unknown)
    XCTAssertEqual(check([:]).state, .inactive)
    // Settings that are off can stay in the list.
    XCTAssertEqual(
      check(["HTTPEnable": 0, "HTTPProxy": "10.0.0.2", "HTTPPort": 8888]).state, .inactive)
    let http: [String: Any] = ["HTTPEnable": 1, "HTTPProxy": "10.0.0.2", "HTTPPort": 8888]
    XCTAssertEqual(check(http).details, ["proxy:10.0.0.2:8888"])
    let https: [String: Any] = ["HTTPSEnable": 1, "HTTPSProxy": "10.0.0.2", "HTTPSPort": 8888]
    XCTAssertEqual(check(http.merging(https) { $1 }).details, ["proxy:10.0.0.2:8888"])
    XCTAssertEqual(check(https).details, ["proxy:10.0.0.2:8888"])
    XCTAssertEqual(check(["ProxyAutoConfigEnable": 1]).details, ["proxy:automatic"])
    // The Simulator uses the proxy of the Mac, so only the reading is tested.
    XCTAssertNotEqual(TrafficInterceptionDetector().check().state, .unknown)
  }

  func testBiometricsStayChangedUntilTheDeviceIsTrusted() {
    let storage = FakeStorage()
    var state = BiometricsState.notEnrolled
    let detector = BiometricsDetector(storage: storage) { state }
    XCTAssertEqual(detector.check(), .unknown("noBiometrics"))
    state = .enrolled("a")
    XCTAssertEqual(detector.check().state, .inactive)
    state = .unavailable
    XCTAssertEqual(detector.check().state, .unknown)
    state = .notEnrolled
    XCTAssertEqual(detector.check().details, ["removed"])
    state = .enrolled("b")
    XCTAssertEqual(detector.check().details, ["changed"])

    let trusted = expectation(description: "trusted")
    ThreatChecks(detectors: [detector], storage: storage).trustCurrentDevice { trusted.fulfill() }
    waitForExpectations(timeout: 10)
    XCTAssertEqual(storage.keychain[.biometrics], "b")
    XCTAssertEqual(detector.check().state, .inactive)
  }

  func testLocation() {
    let check = { origin in LocationSpoofingDetector(readOrigin: { origin }).check() }
    XCTAssertEqual(check(.real).state, .inactive)
    XCTAssertEqual(check(.simulated).state, .active)
    XCTAssertEqual(check(.noPermission).state, .unknown)
    XCTAssertEqual(check(.noLocation).state, .unknown)
  }

  func testRealSystemAnswersDoNotCrash() {
    let answered = expectation(description: "answered")
    DispatchQueue.global().async {
      // The test app has no location permission.
      XCTAssertEqual(LocationSpoofingDetector().check().state, .unknown)
      _ = BiometricsDetector.systemState()
      answered.fulfill()
    }
    waitForExpectations(timeout: 10)
  }

  func testCopiedTextExpires() {
    let pasteboard = UIPasteboard.withUniqueName()
    defer { UIPasteboard.remove(withName: pasteboard.name) }
    SensitiveClipboard.copy("secret", clearAfter: 2, to: pasteboard)
    XCTAssertEqual(pasteboard.string, "secret")
    let gone = expectation(
      for: NSPredicate { _, _ in !pasteboard.hasStrings }, evaluatedWith: nil)
    wait(for: [gone], timeout: 10)
  }

  func testCoverFollowsTheScene() throws {
    let scene = try XCTUnwrap(
      UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
    func post(_ name: Notification.Name) {
      NotificationCenter.default.post(name: name, object: scene)
    }
    let cover = AppSwitcherCover()
    cover.setEnabled(true)
    XCTAssertTrue(cover.windows.isEmpty)
    post(UIScene.willDeactivateNotification)
    post(UIScene.didEnterBackgroundNotification)
    XCTAssertEqual(cover.windows.count, 1)
    let window = try XCTUnwrap(cover.windows.first)
    XCTAssertFalse(window.isHidden)
    XCTAssertFalse(window.isKeyWindow)
    post(UIScene.didActivateNotification)
    XCTAssertTrue(cover.windows.isEmpty)
    XCTAssertTrue(window.isHidden)

    post(UIScene.willDeactivateNotification)
    cover.setEnabled(false)
    XCTAssertTrue(cover.windows.isEmpty)
    post(UIScene.willDeactivateNotification)
    XCTAssertTrue(cover.windows.isEmpty)
  }
}

private final class FakeStorage: DeviceStorage {
  var keychain: [KeychainItem: String] = [:]
  var file: String?
  var isLocked = false

  func readKeychain(_ item: KeychainItem) -> KeychainAnswer {
    if isLocked { return .failed }
    return keychain[item].map { .value($0) } ?? .missing
  }

  func writeKeychain(_ item: KeychainItem, _ value: String) -> Bool {
    keychain[item] = value
    return true
  }

  func readFile() -> String? { file }
  func writeFile(_ value: String) { file = value }

  func reset() {
    keychain = [:]
    file = nil
  }
}

@MainActor
final class AppAttestTests: XCTestCase {
  private let service = FakeAttestService()
  private let file = FileManager.default.temporaryDirectory.appendingPathComponent(
    UUID().uuidString)
  private lazy var attest = AppAttest(service: service, file: file)

  override func tearDown() async throws {
    try? FileManager.default.removeItem(at: file)
  }

  func testRegistersAKeyOnceAndThenSignsWithIt() async throws {
    let first = try await attest.proof(for: "abc")
    XCTAssertEqual(first.asMap["type"] as? String, "appAttestKey")
    XCTAssertEqual(first.asMap["keyId"] as? String, "key1")
    attest.setKey("key1", accepted: true)
    // As after a restart of the app.
    attest = AppAttest(service: service, file: file)
    let second = try await attest.proof(for: "abc")
    XCTAssertEqual(second.asMap["type"] as? String, "appAttestAssertion")
    XCTAssertEqual(service.calls, ["generate", "attest key1", "assert key1"])
    XCTAssertEqual(
      service.hash?.base64EncodedString(), "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=")
    let values = try file.resourceValues(forKeys: [.isExcludedFromBackupKey])
    XCTAssertEqual(values.isExcludedFromBackup, true)
  }

  func testMakesANewKeyWhenTheServerRefusesIt() async throws {
    _ = try await attest.proof(for: "abc")
    attest.setKey("key1", accepted: false)
    let next = try await attest.proof(for: "abc")
    XCTAssertEqual(next.keyId, "key2")
    for accepted in [false, true] {
      attest.setKey("key1", accepted: accepted)
      XCTAssertEqual(attest.savedKey, AppAttest.SavedKey(id: "key2", isAccepted: false))
    }
  }

  func testMakesANewKeyWhenTheOldOneIsGone() async throws {
    attest.setKey("old", accepted: true)
    service.assertError = DCError(.invalidKey)
    let proof = try await attest.proof(for: "abc")
    XCTAssertEqual(proof, AppAttest.Proof(isNewKey: true, keyId: "key1", object: Data("a".utf8)))
  }

  func testKeepsTheKeyWhenAnAssertionFailsOtherwise() async {
    attest.setKey("old", accepted: true)
    service.assertError = DCError(.unknownSystemFailure)
    await assertFails(.unknownSystemFailure)
    XCTAssertEqual(attest.savedKey, AppAttest.SavedKey(id: "old", isAccepted: true))
  }

  func testTriesTheSameKeyAgainOnlyWhenAppleWasAway() async throws {
    service.attestErrors = [DCError(.serverUnavailable)]
    await assertFails(.serverUnavailable)
    let proof = try await attest.proof(for: "abc")
    XCTAssertEqual(proof.keyId, "key1")

    // The server never answered, and Apple does not attest the key twice.
    service.attestErrors = [DCError(.invalidKey)]
    let next = try await attest.proof(for: "abc")
    XCTAssertEqual(next.keyId, "key2")

    service.attestErrors = [DCError(.invalidInput)]
    await assertFails(.invalidInput)
    XCTAssertNil(attest.savedKey)
  }

  func testSignsARequestOnlyWithAKeyThatTheServerHas() async throws {
    func assertNoKey(_ calls: [String]) async {
      do {
        _ = try await attest.proof(for: "abc", needsSavedKey: true)
        XCTFail("There is a proof")
      } catch {
        XCTAssertTrue(error is AppAttest.NoSavedKey)
      }
      XCTAssertEqual(service.calls, calls)
    }
    await assertNoKey([])
    _ = try await attest.proof(for: "abc")
    await assertNoKey(["generate", "attest key1"])
    attest.setKey("key1", accepted: true)
    let proof = try await attest.proof(for: "abc", needsSavedKey: true)
    XCTAssertFalse(proof.isNewKey)
    service.assertError = DCError(.invalidKey)
    await assertNoKey(["generate", "attest key1", "assert key1", "assert key1"])
    XCTAssertNil(attest.savedKey)
  }

  func testFailsWithoutAppAttest() async {
    service.isSupported = false
    await assertFails(.featureUnsupported)
    XCTAssertEqual(service.calls, [])
  }

  func testTheSimulatorReportsAnErrorToDart() {
    let plugin = AppSecurityHandlerPlugin(detectors: [])
    let answered = expectation(description: "answered")
    plugin.handle(
      FlutterMethodCall(
        methodName: "requestIntegrityProof", arguments: ["challenge": "0123456789abcdef"])
    ) {
      XCTAssertEqual(($0 as? FlutterError)?.code, "appAttest")
      answered.fulfill()
    }
    waitForExpectations(timeout: 10)
  }

  private func assertFails(_ code: DCError.Code) async {
    do {
      _ = try await attest.proof(for: "abc")
      XCTFail("There is a proof")
    } catch {
      XCTAssertEqual((error as? DCError)?.code, code)
    }
  }
}

private final class FakeAttestService: AttestService {
  var isSupported = true
  var assertError: DCError?
  var attestErrors: [DCError] = []
  var calls: [String] = []
  var hash: Data?
  private var keys = 0

  func generateKey() async throws -> String {
    calls.append("generate")
    keys += 1
    return "key\(keys)"
  }

  func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data {
    calls.append("attest \(keyId)")
    if !attestErrors.isEmpty { throw attestErrors.removeFirst() }
    return Data("a".utf8)
  }

  func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data {
    calls.append("assert \(keyId)")
    hash = clientDataHash
    if let assertError { throw assertError }
    return Data("s".utf8)
  }
}

final class CodeScannerTests: XCTestCase {
  private let pageSize = Int(vm_page_size)

  func testFindsOnlyALibraryThatWasChangedInMemory() throws {
    XCTAssertEqual(HookDetector().check(), DetectionResult(state: .inactive))
    // Any function that nothing calls in the meantime.
    let function = try XCTUnwrap(dlsym(UnsafeMutableRawPointer(bitPattern: -2), "a64l"))
    let page = vm_address_t(UInt(bitPattern: function)) & ~vm_address_t(pageSize - 1)
    let original = try remap(page, to: 0, flags: VM_FLAGS_ANYWHERE)
    XCTAssertEqual(
      vm_protect(
        mach_task_self_, page, vm_size_t(pageSize), 0,
        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY), KERN_SUCCESS)
    let byte = try XCTUnwrap(UnsafeMutablePointer<UInt8>(bitPattern: UInt(page)))
    byte.pointee = byte.pointee
    XCTAssertEqual(
      vm_protect(
        mach_task_self_, page, vm_size_t(pageSize), 0, VM_PROT_READ | VM_PROT_EXECUTE),
      KERN_SUCCESS)

    XCTAssertEqual(CodeScanner.scan()?.contains("libsystem_c.dylib"), true)
    XCTAssertEqual(HookDetector().check().details, ["code:libsystem_c.dylib"])

    // The other tests need a clean process.
    _ = try remap(original, to: page, flags: VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE)
    vm_deallocate(mach_task_self_, original, vm_size_t(pageSize))
    XCTAssertEqual(HookDetector().check().state, .inactive)
  }

  private func remap(_ source: vm_address_t, to target: vm_address_t, flags: Int32) throws
    -> vm_address_t
  {
    var address = target
    var current: vm_prot_t = 0
    var maximum: vm_prot_t = 0
    let result = vm_remap(
      mach_task_self_, &address, vm_size_t(pageSize), 0, flags, mach_task_self_, source, 0,
      &current, &maximum, VM_INHERIT_COPY)
    XCTAssertEqual(result, KERN_SUCCESS)
    return address
  }

  func testFindsAChangedPageNextToOneThatWasNotChanged() throws {
    // A file of two pages, as a library has them.
    let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try Data(repeating: 1, count: pageSize * 2).write(to: file)
    defer { try? FileManager.default.removeItem(at: file) }
    let descriptor = open(file.path, O_RDONLY)
    defer { close(descriptor) }
    let memory = try XCTUnwrap(
      mmap(nil, pageSize * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE, descriptor, 0))
    try XCTSkipIf(memory == MAP_FAILED)
    defer { munmap(memory, pageSize * 2) }
    // Read both, and change only the second.
    let bytes = memory.assumingMemoryBound(to: UInt8.self)
    XCTAssertEqual(bytes[0], 1)
    bytes[pageSize] = 2
    XCTAssertEqual(mprotect(memory, pageSize * 2, PROT_READ | PROT_EXEC), 0)
    XCTAssertEqual(CodeScanner.scan()?.contains("generated"), true)
    let start = vm_address_t(UInt(bitPattern: memory))
    XCTAssertFalse(CodeScanner.isGenerated(start))
    XCTAssertTrue(CodeScanner.isGenerated(start + vm_address_t(pageSize)))
  }

  func testFindsCodeThatWasMadeInMemory() throws {
    let memory = try XCTUnwrap(
      mmap(nil, pageSize, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0))
    defer { munmap(memory, pageSize) }
    memset(memory, 1, pageSize)
    XCTAssertEqual(mprotect(memory, pageSize, PROT_READ | PROT_EXEC), 0)
    XCTAssertEqual(CodeScanner.scan()?.contains("generated"), true)
  }

  func testHooksAreUnknownIfTheMemoryCannotBeRead() {
    var probe = ProcessProbe()
    probe.loadedLibraries = { [] }
    probe.isLocalPortOpen = { _ in false }
    probe.changedFunctions = { [] }
    probe.modifiedCode = { nil }
    XCTAssertEqual(HookDetector(probe: probe).check(), .unknown("noCodeCheck"))
    probe.modifiedCode = { [] }
    XCTAssertEqual(HookDetector(probe: probe).check().state, .inactive)
    probe.hiddenLibraries = { nil }
    XCTAssertEqual(HookDetector(probe: probe).check(), .unknown("noLibraryList"))
    probe.hiddenLibraries = { [] }
    probe.threadNames = { nil }
    XCTAssertEqual(HookDetector(probe: probe).check(), .unknown("noThreads"))
    // What was found still counts.
    probe.modifiedCode = { nil }
    probe.changedFunctions = { ["table:Runner"] }
    XCTAssertEqual(HookDetector(probe: probe).check().details, ["table:Runner"])
  }

  func testCodeMadeInMemoryIsNoProofOnItsOwn() {
    var probe = ProcessProbe()
    probe.loadedLibraries = { [] }
    probe.isLocalPortOpen = { _ in false }
    probe.changedFunctions = { [] }
    probe.modifiedCode = { ["generated"] }
    XCTAssertEqual(HookDetector(probe: probe).check(), DetectionResult(state: .inactive))
    probe.changedFunctions = { ["table:Runner"] }
    XCTAssertEqual(
      HookDetector(probe: probe).check().details, ["table:Runner", "code:generated"])
  }
}

final class FunctionScannerTests: XCTestCase {
  private typealias Method = @convention(c) (AnyObject, Selector) -> AnyObject?
  private let method = class_getInstanceMethod(
    Bundle.self, #selector(getter: Bundle.bundleIdentifier))!

  func testFindsAMethodThatLeadsToCodeMadeInMemory() throws {
    XCTAssertEqual(FunctionScanner.scan(), [])
    let size = Int(vm_page_size)
    let memory = try XCTUnwrap(
      mmap(nil, size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0))
    // mov x0, #0; ret
    memory.assumingMemoryBound(to: UInt32.self).update(repeating: 0xd65f_03c0, count: 2)
    memory.assumingMemoryBound(to: UInt32.self).pointee = 0xd280_0000
    XCTAssertEqual(mprotect(memory, size, PROT_READ | PROT_EXEC), 0)
    let original = method_setImplementation(method, OpaquePointer(memory))
    let found = FunctionScanner.scan()
    method_setImplementation(method, original)
    munmap(memory, size)
    XCTAssertEqual(found, ["method:NSBundle.bundleIdentifier"])
  }

  func testAllowsAMethodThatAnSdkReplacedWithABlock() {
    let block: @convention(block) (AnyObject) -> AnyObject? = { _ in nil }
    let original = method_setImplementation(method, imp_implementationWithBlock(block))
    let found = FunctionScanner.scan()
    method_setImplementation(method, original)
    XCTAssertEqual(found, [])
  }

  func testBothNamesOfAFolderAreTheSame() {
    XCTAssertEqual(FunctionScanner.withoutPrivate("/private/var/a"), "/var/a")
    XCTAssertEqual(FunctionScanner.withoutPrivate("/var/a"), "/var/a")
    XCTAssertEqual(FunctionScanner.withoutPrivate("/privateer/a"), "/privateer/a")
  }

  func testKnowsTheFoldersOfJailbreaks() {
    for path in [
      "/var/jb/usr/lib/TweakInject/a.dylib", "/private/var/mobile/a.dylib",
      "/private/preboot/1A2B/dopamine-x/procursus/usr/lib/a.dylib",
      "/Library/MobileSubstrate/DynamicLibraries/a.dylib", "/cores/binpack/usr/lib/a.dylib",
      "/private/var/containers/Bundle/Application/.jbroot-1A2B3C4D5E6F7A8B/usr/lib/a.dylib",
    ] {
      XCTAssertTrue(FunctionScanner.isFromJailbreak(path), path)
    }
    for path in [
      "/System/Library/Frameworks/UIKit.framework/UIKit", "/usr/lib/libobjc.A.dylib",
      "/private/var/containers/Bundle/Application/1A2B/Runner.app/Runner",
      "/private/preboot/Cryptexes/OS/usr/lib/libobjc.A.dylib",
      "/Developer/usr/lib/libMainThreadChecker.dylib",
      "/private/var/run/com.apple.security.cryptexd/mnt/iOS/usr/lib/libobjc.A.dylib",
    ] {
      XCTAssertFalse(FunctionScanner.isFromJailbreak(path), path)
    }
    let app = "/private/var/folders/a/b/X/1A2B/d/Wrapper/Runner.app/Runner"
    XCTAssertFalse(FunctionScanner.isFromJailbreak(app, onMac: true))
    XCTAssertTrue(FunctionScanner.isFromJailbreak(app, onMac: false))
  }
}

final class CodeSignatureTests: XCTestCase {
  private func bytes(_ numbers: [UInt32]) -> [UInt8] {
    numbers.flatMap { number in withUnsafeBytes(of: number.bigEndian, Array.init) }
  }

  private func codeDirectory(team: String?) -> [UInt8] {
    var numbers = [UInt32](repeating: 0, count: 13)
    numbers[0] = 0xfade_0c02
    numbers[2] = 0x20400
    numbers[12] = team == nil ? 0 : 52
    return bytes(numbers) + Array((team ?? "").utf8) + [0, 0]
  }

  private func teams(_ parts: [[UInt8]]) -> Set<String>? {
    var index: [UInt32] = [0xfade_0cc0, 0, UInt32(parts.count)]
    var offset = 12 + parts.count * 8
    for part in parts {
      index += [0, UInt32(offset)]
      offset += part.count
    }
    return (bytes(index) + parts.joined()).withUnsafeBytes(CodeSignature.teamIds(in:))
  }

  func testReadsTheTeamOfEachPart() {
    let good = codeDirectory(team: "A1B2C3D4E5")
    XCTAssertEqual(teams([good, bytes([0xfade_7171, 8])]), ["A1B2C3D4E5"])
    XCTAssertEqual(teams([good, codeDirectory(team: "ZZZZZZZZZZ")]), ["A1B2C3D4E5", "ZZZZZZZZZZ"])
    XCTAssertEqual(teams([codeDirectory(team: nil)]), [""])
    XCTAssertNil(teams([]))
    XCTAssertNil([UInt8](repeating: 1, count: 6).withUnsafeBytes(CodeSignature.teamIds(in:)))
  }
}

private class SilentDelegate: NSObject, UIApplicationDelegate {}

/// Has an answer of its own.
private class StrictDelegate: NSObject, UIApplicationDelegate {
  func application(
    _ application: UIApplication,
    shouldAllowExtensionPointIdentifier point: UIApplication.ExtensionPointIdentifier
  ) -> Bool { point == .keyboard }
}

private final class InheritingDelegate: StrictDelegate {}

@MainActor
final class KeyboardBlockerTests: XCTestCase {
  override func tearDown() async throws {
    _ = KeyboardBlocker.setEnabled(false)
  }

  private func allows(
    _ delegate: UIApplicationDelegate, _ point: UIApplication.ExtensionPointIdentifier = .keyboard
  ) -> Bool? {
    delegate.application?(.shared, shouldAllowExtensionPointIdentifier: point)
  }

  func testBlocksKeyboardsAndKeepsTheAnswersOfTheApp() throws {
    let app = try XCTUnwrap(UIApplication.shared.delegate)
    let silent = SilentDelegate()
    let inheriting = InheritingDelegate()
    let strict = StrictDelegate()
    XCTAssertNil(allows(silent))
    // Twice, because it must not wrap its own answer.
    let own: [UIApplicationDelegate] = [silent, inheriting, strict]
    for delegate in own + own {
      XCTAssertTrue(KeyboardBlocker.prepare(delegate))
    }
    let other = UIApplication.ExtensionPointIdentifier(rawValue: "other")

    for isBlocking in [true, false, true, false] {
      XCTAssertEqual(KeyboardBlocker.setEnabled(isBlocking), isBlocking)
      XCTAssertTrue(UIApplication.shared.delegate === app)
      for delegate in [app] + own {
        XCTAssertEqual(allows(delegate), !isBlocking)
      }
      XCTAssertEqual(allows(silent, other), true)
      XCTAssertEqual(allows(strict, other), false)
      XCTAssertEqual(allows(inheriting, other), false)
    }
  }
}

@MainActor
final class ScreenProtectionsTests: XCTestCase {
  func testTurnsOffOnlyWhatThisEngineTurnedOn() {
    var calls: [String] = []
    let protections = ScreenProtections(switches: [
      "a": { calls.append("a \($0)"); return $0 },
      "b": { calls.append("b \($0)"); return $0 },
      "c": { calls.append("c \($0)"); return $0 },
    ])
    XCTAssertTrue(protections.setEnabled("a", true))
    XCTAssertTrue(protections.setEnabled("b", true))
    XCTAssertFalse(protections.setEnabled("b", false))
    XCTAssertFalse(protections.setEnabled("onlyAndroid", true))
    XCTAssertTrue(protections.isActive("a"))
    XCTAssertFalse(protections.isActive("b"))
    calls = []
    protections.turnOffAll()
    protections.turnOffAll()
    XCTAssertEqual(calls, ["a false"])
    XCTAssertFalse(protections.isActive("a"))
  }

  func testKeyboardsWorkAgainWhenTheEngineStops() throws {
    let app = try XCTUnwrap(UIApplication.shared.delegate)
    func allows() -> Bool? {
      app.application?(.shared, shouldAllowExtensionPointIdentifier: .keyboard)
    }
    let protections = ScreenProtections()
    XCTAssertTrue(protections.setEnabled("thirdPartyKeyboards", true))
    XCTAssertEqual(allows(), false)
    protections.turnOffAll()
    XCTAssertEqual(allows(), true)
  }

  func testKnowsEveryProtectionOfIos() {
    let protections = ScreenProtections()
    for id in ["screenRecording", "appSwitcher", "thirdPartyKeyboards"] {
      XCTAssertTrue(protections.setEnabled(id, true), id)
    }
    protections.turnOffAll()
    for id in ["screenshots", "overlays", "nativeWindows"] {
      XCTAssertFalse(protections.setEnabled(id, true), id)
    }
  }
}
