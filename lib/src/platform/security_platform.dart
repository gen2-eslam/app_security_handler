import 'dart:typed_data';

import '../call_state.dart';
import '../dev_mode_status.dart';
import '../malware_scan.dart';
import '../passcode_status.dart';
import '../screen_recording_status.dart';
import '../screenshot_event.dart';
import '../security_config.dart';
import '../security_threat.dart';
import '../vpn_status.dart';

/// What the native side provides. Tests replace it with a fake.
abstract interface class SecurityPlatform {
  Future<VpnStatus> checkVpn();

  Stream<VpnStatus> get onVpnChanged;

  Future<PasscodeStatus> checkPasscode();

  Future<DevModeStatus> checkDevMode();

  Stream<ScreenshotEvent> get onScreenshot;

  /// Returns whether screenshots are blocked by the platform. iOS only blocks
  /// them with [iosSecureField].
  Future<bool> setScreenshotBlocking(
    bool enabled, {
    required bool iosSecureField,
  });

  /// Reports the current status first, then every change.
  Stream<ScreenRecordingStatus> get onScreenRecording;

  /// Returns whether the platform has a cover.
  Future<bool> setScreenRecordingCover(bool enabled);

  Future<ThreatStatus> checkThreat(
    SecurityThreat threat,
    SecurityConfig config,
  );

  Future<void> trustCurrentDevice();

  Future<MalwareScan> scanForMalware(MalwareRules rules);

  Future<Uint8List?> appIcon(String packageName);

  Stream<CallState> get onOngoingCall;

  Future<bool> setOverlayBlocking(bool enabled);

  Future<bool> setScreenControlBlocking(bool enabled);

  Future<bool> isOverlayBlocked();

  Future<bool> isScreenControlBlocked();

  Future<bool> isScreenshotBlocked();
}
