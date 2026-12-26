/// What `onScreenshot` reports.
enum ScreenshotEvent {
  /// The user took a screenshot. It is too late to stop it, unless
  /// `setScreenshotBlocking` was already on: then Android can still report the
  /// attempt, but the image does not show the app.
  taken,

  /// This device cannot report screenshots, because it runs a version older
  /// than Android 14. No other event follows.
  unsupported,
}
