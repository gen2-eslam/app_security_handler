import DeviceCheck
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
    writable: Bool = false, port: UInt16? = nil
  ) -> ProcessProbe {
    ProcessProbe(
      exists: { files.contains($0) }, loadedLibraries: { libraries },
      canWriteOutsideSandbox: { writable }, isLocalPortOpen: { $0 == port })
  }

  func testJailbreak() {
    let check = { JailbreakDetector(probe: $0, onSimulator: false).check() }
    XCTAssertEqual(check(probe()).state, .inactive)
    XCTAssertEqual(check(probe(files: ["/var/jb"])).details, ["file:/var/jb"])
    XCTAssertEqual(check(probe(writable: true)).details, ["sandbox"])
    XCTAssertEqual(JailbreakDetector(onSimulator: true).check().state, .unknown)
  }

  func testHooks() {
    XCTAssertEqual(HookDetector(probe: probe()).check().state, .inactive)
    XCTAssertEqual(
      HookDetector(probe: probe(libraries: ["/tmp/FridaGadget.dylib"])).check().details,
      ["library:frida"])
    XCTAssertEqual(HookDetector(probe: probe(port: 27042)).check().details, ["port:27042"])
  }

  func testDebugger() {
    XCTAssertEqual(DebuggerDetector { 0 }.check().state, .inactive)
    XCTAssertEqual(DebuggerDetector { P_TRACED | 1 }.check().state, .active)
    XCTAssertEqual(DebuggerDetector { nil }.check().state, .unknown)
    XCTAssertNotNil(DebuggerDetector.processFlags())
  }

  func testAppIntegrity() {
    func check(_ config: [String: Any], team: String? = "A1B2C3D4E5") -> DetectionResult {
      AppIntegrityDetector(bundleId: "com.app", readTeamId: { team }).check(config: config)
    }
    let expected: [String: Any] = ["iosBundleIds": ["com.app"], "iosTeamId": "A1B2C3D4E5"]
    XCTAssertEqual(check(expected).state, .inactive)
    XCTAssertEqual(check(expected, team: "ZZZZZZZZZZ").details, ["team:ZZZZZZZZZZ"])
    XCTAssertEqual(check(expected, team: nil).state, .unknown)
    XCTAssertEqual(check(["iosBundleIds": ["com.other"]]).details, ["bundle:com.app"])
    XCTAssertEqual(check(["iosTeamId": NSNull()]).state, .unknown)
    XCTAssertEqual(AppIntegrityDetector.teamId(fromGroup: "A1B2C3D4E5.com.app"), "A1B2C3D4E5")
    XCTAssertNil(AppIntegrityDetector.teamId(fromGroup: "com.app"))
  }

  func testStoreAndHardware() {
    XCTAssertEqual(
      UnofficialStoreDetector(hasProfile: { true }, onSimulator: false).check().state, .active)
    XCTAssertEqual(
      UnofficialStoreDetector(hasProfile: { false }, onSimulator: false).check().state, .inactive)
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
    attest.setKey("key1", accepted: false)
    XCTAssertEqual(attest.savedKey?.id, "key2")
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
    probe.modifiedCode = { nil }
    XCTAssertEqual(HookDetector(probe: probe).check().state, .unknown)
    probe.modifiedCode = { ["generated"] }
    XCTAssertEqual(HookDetector(probe: probe).check().details, ["code:generated"])
  }
}
