/// Every screen protection of iOS, by the name Dart uses. Register new ones here.
final class ScreenProtections {
  /// Turns it on or off, and returns what Dart should answer.
  typealias Switch = (Bool) -> Bool

  private let switches: [String: Switch]
  private let isScreenshotBlocked: () -> Bool
  private var enabled: Set<String> = []

  convenience init() {
    let secureField = SecureFieldBlocker()
    let recordingCover = ScreenRecordingCover()
    let appSwitcherCover = AppSwitcherCover()
    self.init(
      switches: [
        "iosScreenshots": secureField.setEnabled,
        "screenRecording": {
          recordingCover.setEnabled($0)
          return true
        },
        "appSwitcher": {
          appSwitcherCover.setEnabled($0)
          return $0
        },
        // Flutter calls plugins on the main thread.
        "thirdPartyKeyboards": { enabled in
          MainActor.assumeIsolated { KeyboardBlocker.setEnabled(enabled) }
        },
      ],
      isScreenshotBlocked: { secureField.isActive })
  }

  init(switches: [String: Switch], isScreenshotBlocked: @escaping () -> Bool = { false }) {
    self.switches = switches
    self.isScreenshotBlocked = isScreenshotBlocked
  }

  /// False for one that only Android has.
  func setEnabled(_ id: String, _ isEnabled: Bool) -> Bool {
    guard let set = switches[id] else { return false }
    if isEnabled { enabled.insert(id) } else { enabled.remove(id) }
    return set(isEnabled)
  }

  func isActive(_ id: String) -> Bool {
    // iOS can undo this one.
    id == "iosScreenshots" ? isScreenshotBlocked() : enabled.contains(id)
  }

  /// Turns off what this engine turned on. Another engine can still need the rest.
  func turnOffAll() {
    for id in enabled { _ = switches[id]?(false) }
    enabled = []
  }
}
