/// A way to protect what is on the screen, for `SensitivePage`.
///
/// One that the platform does not have does nothing there.
enum ScreenProtection {
  /// Blocks screenshots and recordings. Android only. Like
  /// `setScreenshotBlocking`.
  screenshots,

  /// Blocks screenshots and recordings on iOS, in a way that Apple does not
  /// document. Read about `iosSecureField` in `setScreenshotBlocking` first. Not
  /// in [standard].
  iosScreenshots,

  /// A black cover while the screen is recorded. iOS only. Like
  /// `setScreenRecordingCover`.
  screenRecording,

  /// Hides windows of other apps. Android 12 and later. Like
  /// `setOverlayBlocking`.
  overlays,

  /// Ignores touches through a window of another app. Android only. Like
  /// `setObscuredTouchBlocking`.
  obscuredTouches,

  /// Hides the page from accessibility services. Android only. Before Android 14
  /// that includes TalkBack, so blind users cannot use the page. Like
  /// `setScreenControlBlocking`.
  screenControl,

  /// Allows only the keyboard of the system. iOS only. Like
  /// `setThirdPartyKeyboardBlocking`.
  thirdPartyKeyboards,

  /// Hides the app in the app switcher. Like `setAppSwitcherCover`. Not in
  /// [standard], because most apps want it all the time.
  appSwitcher,

  /// Extends the others to native dialogs. Android 10 and later. Like
  /// `setNativeWindowProtection`.
  nativeWindows;

  /// What `SensitivePage` turns on when you do not choose.
  static const Set<ScreenProtection> standard = {
    screenshots,
    screenRecording,
    overlays,
    obscuredTouches,
    screenControl,
    thirdPartyKeyboards,
    nativeWindows,
  };
}
