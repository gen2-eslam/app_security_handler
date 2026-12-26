import '../dev_mode_status.dart';
import '../passcode_status.dart';
import '../screen_recording_status.dart';
import '../screenshot_event.dart';
import '../vpn_status.dart';

/// What the native side provides. Tests replace it with a fake.
abstract interface class SecurityPlatform {
  Future<VpnStatus> checkVpn();

  Stream<VpnStatus> get onVpnChanged;

  Future<PasscodeStatus> checkPasscode();

  Future<DevModeStatus> checkDevMode();

  Stream<ScreenshotEvent> get onScreenshot;

  /// Returns whether the platform can block screenshots.
  Future<bool> setScreenshotBlocking(bool enabled);

  /// Reports the current status first, then every change.
  Stream<ScreenRecordingStatus> get onScreenRecording;

  /// Returns whether the platform has a cover.
  Future<bool> setScreenRecordingCover(bool enabled);
}
