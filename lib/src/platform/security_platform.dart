import 'dart:typed_data';

import '../call_state.dart';
import '../dev_mode_status.dart';
import '../malware_scan.dart';
import '../passcode_status.dart';
import '../screen_recording_status.dart';
import '../screenshot_event.dart';
import '../security_config.dart';
import '../security_threat.dart';
import '../server_verification.dart';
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

  /// Asks Google or Apple for a proof that contains the hash of [challenge].
  ///
  /// `provesBootloader` is whether the proof can say that the bootloader is
  /// locked. Throws a `PlatformException` if there is no proof.
  Future<({IntegrityProof proof, bool provesBootloader})> requestIntegrityProof(
    String challenge, {
    required int? androidCloudProjectNumber,
  });

  /// Keeps the App Attest key for the next proof, or forgets it.
  Future<void> setAppAttestKeyAccepted(String keyId, {required bool accepted});

  Future<MalwareScan> scanForMalware(MalwareRules rules);

  Future<Uint8List?> appIcon(String packageName);

  Stream<CallState> get onOngoingCall;

  Future<bool> setOverlayBlocking(bool enabled);

  Future<bool> setScreenControlBlocking(bool enabled);

  Future<bool> isOverlayBlocked();

  Future<bool> isScreenControlBlocked();

  Future<bool> isScreenshotBlocked();

  Future<bool> setObscuredTouchBlocking(bool enabled);

  Future<bool> setNativeWindowProtection(bool enabled);

  Future<bool> setAppSwitcherCover(bool enabled);

  /// Always false on Android.
  Future<bool> setThirdPartyKeyboardBlocking(bool enabled);

  /// iOS removes the text itself after [clearAfter].
  Future<void> copySensitive(String text, Duration clearAfter);

  /// Removes the text of the last [copySensitive], unless something else was
  /// copied. Returns false if the app may not look now. Always true on iOS.
  Future<bool> clearSensitive();
}
