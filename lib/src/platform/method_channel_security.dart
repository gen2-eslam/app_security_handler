import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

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
import 'security_platform.dart';

/// Talks to the Android and iOS code over platform channels.
class MethodChannelSecurity implements SecurityPlatform {
  static const _methods = MethodChannel('app_security_handler');
  static const _vpnEvents = EventChannel('app_security_handler/vpn');
  static const _screenshotEvents = EventChannel(
    'app_security_handler/screenshot',
  );
  static const _screenRecordingEvents = EventChannel(
    'app_security_handler/screenRecording',
  );
  static const _callEvents = EventChannel('app_security_handler/ongoingCall');

  @override
  Future<VpnStatus> checkVpn() async {
    try {
      return VpnStatus.fromMap(
        await _methods.invokeMapMethod<Object?, Object?>('check', 'vpn'),
      );
    } on PlatformException {
      return const VpnStatus(VpnState.unknown);
    }
  }

  @override
  Future<PasscodeStatus> checkPasscode() async {
    try {
      return PasscodeStatus.fromMap(
        await _methods.invokeMapMethod<Object?, Object?>('check', 'passcode'),
      );
    } on PlatformException {
      return PasscodeStatus.unknown;
    }
  }

  @override
  Future<DevModeStatus> checkDevMode() async {
    try {
      return DevModeStatus.fromMap(
        await _methods.invokeMapMethod<Object?, Object?>('check', 'devMode'),
      );
    } on PlatformException {
      return DevModeStatus.unknown;
    }
  }

  // One shared stream: an EventChannel supports a single native listener.
  @override
  late final Stream<VpnStatus> onVpnChanged = _vpnEvents
      .receiveBroadcastStream()
      .map((event) => VpnStatus.fromMap(event is Map ? event : null));

  @override
  late final Stream<ScreenshotEvent> onScreenshot = _screenshotEvents
      .receiveBroadcastStream()
      .map((event) => ScreenshotEvent.values.byName(event as String));

  @override
  Future<bool> setScreenshotBlocking(
    bool enabled, {
    required bool iosSecureField,
  }) async =>
      await _methods.invokeMethod<bool>('setScreenshotBlocking', {
        'enabled': enabled,
        'iosSecureField': iosSecureField,
      }) ??
      false;

  @override
  late final Stream<ScreenRecordingStatus> onScreenRecording =
      _screenRecordingEvents.receiveBroadcastStream().map(
        (event) => ScreenRecordingStatus.values.byName(event as String),
      );

  @override
  Future<bool> setScreenRecordingCover(bool enabled) async =>
      await _methods.invokeMethod<bool>('setScreenRecordingCover', enabled) ??
      false;

  @override
  Future<ThreatStatus> checkThreat(
    SecurityThreat threat,
    SecurityConfig config,
  ) async {
    try {
      return ThreatStatus.fromMap(
        await _methods.invokeMapMethod<Object?, Object?>('checkThreat', {
          'id': threat.name,
          'config': config.toMap(),
        }),
      );
    } on PlatformException {
      return const ThreatStatus(ThreatState.unknown);
    }
  }

  @override
  Future<void> trustCurrentDevice() =>
      _methods.invokeMethod<void>('trustCurrentDevice');

  @override
  Future<({IntegrityProof proof, bool provesBootloader})> requestIntegrityProof(
    String challenge, {
    required int? androidCloudProjectNumber,
  }) async {
    final map = (await _methods.invokeMapMethod<String, Object?>(
      'requestIntegrityProof',
      {'challenge': challenge, 'cloudProjectNumber': androidCloudProjectNumber},
    ))!;
    return (
      proof: IntegrityProof(
        type: IntegrityProofType.values.byName(map['type']! as String),
        challenge: challenge,
        token: map['token']! as String,
        keyId: map['keyId'] as String?,
      ),
      provesBootloader: map['provesBootloader'] == true,
    );
  }

  @override
  Future<void> setAppAttestKeyAccepted(
    String keyId, {
    required bool accepted,
  }) => _methods.invokeMethod<void>('setAppAttestKeyAccepted', {
    'keyId': keyId,
    'accepted': accepted,
  });

  @override
  Future<bool> setAppSwitcherCover(bool enabled) async =>
      await _methods.invokeMethod<bool>('setAppSwitcherCover', enabled) ??
      false;

  @override
  Future<bool> setThirdPartyKeyboardBlocking(bool enabled) async =>
      !_isAndroid &&
      (await _methods.invokeMethod<bool>(
            'setThirdPartyKeyboardBlocking',
            enabled,
          ) ??
          false);

  @override
  Future<void> copySensitive(String text, Duration clearAfter) =>
      _methods.invokeMethod<void>('copySensitive', {
        'text': text,
        'clearAfterMs': clearAfter.inMilliseconds,
      });

  @override
  Future<bool> clearSensitive() async =>
      !_isAndroid ||
      (await _methods.invokeMethod<bool>('clearSensitive') ?? false);

  // The rest is only on Android.

  static bool get _isAndroid => defaultTargetPlatform == TargetPlatform.android;

  static void _requireAndroid(String name) {
    if (!_isAndroid) throw UnsupportedError('$name only works on Android');
  }

  Future<bool> _askAndroid(String method, [Object? arguments]) async =>
      _isAndroid &&
      (await _methods.invokeMethod<bool>(method, arguments) ?? false);

  @override
  Future<MalwareScan> scanForMalware(MalwareRules rules) async {
    _requireAndroid('scanForMalware');
    final map = await _methods.invokeMapMethod<Object?, Object?>(
      'scanForMalware',
      rules.toMap(),
    );
    return MalwareScan.fromMap(map!);
  }

  @override
  Future<Uint8List?> appIcon(String packageName) async {
    _requireAndroid('appIcon');
    return _methods.invokeMethod<Uint8List>('appIcon', packageName);
  }

  @override
  late final Stream<CallState> onOngoingCall = _isAndroid
      ? _callEvents.receiveBroadcastStream().map(
          (event) => CallState.values.byName(event as String),
        )
      : Stream.multi((controller) {
          controller.addError(
            UnsupportedError('onOngoingCall only works on Android'),
          );
          controller.closeSync();
        }, isBroadcast: true);

  @override
  Future<bool> setOverlayBlocking(bool enabled) =>
      _askAndroid('setOverlayBlocking', enabled);

  @override
  Future<bool> setScreenControlBlocking(bool enabled) =>
      _askAndroid('setScreenControlBlocking', enabled);

  @override
  Future<bool> setObscuredTouchBlocking(bool enabled) =>
      _askAndroid('setObscuredTouchBlocking', enabled);

  @override
  Future<bool> setNativeWindowProtection(bool enabled) =>
      _askAndroid('setNativeWindowProtection', enabled);

  @override
  Future<bool> isOverlayBlocked() => _askAndroid('isOverlayBlocked');

  @override
  Future<bool> isScreenControlBlocked() =>
      _askAndroid('isScreenControlBlocked');

  @override
  Future<bool> isScreenshotBlocked() async =>
      await _methods.invokeMethod<bool>('isScreenshotBlocked') ?? false;
}
