import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../call_state.dart';
import '../dev_mode_status.dart';
import '../malware_scan.dart';
import '../passcode_status.dart';
import '../request_decision.dart';
import '../screen_protection.dart';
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
  static const _rejectedEvents = EventChannel(
    'app_security_handler/rejected_requests',
  );

  /// An answer that is not a map says nothing, so the status becomes unknown. An
  /// error here would also take away the answers of all other checks.
  static Map<Object?, Object?>? _asMap(Object? answer) =>
      answer is Map ? answer : null;

  @override
  Future<VpnStatus> checkVpn() async {
    try {
      return VpnStatus.fromMap(
        _asMap(await _methods.invokeMethod<Object?>('check', 'vpn')),
      );
    } on PlatformException {
      return const VpnStatus(VpnState.unknown);
    }
  }

  @override
  Future<PasscodeStatus> checkPasscode() async {
    try {
      return PasscodeStatus.fromMap(
        _asMap(await _methods.invokeMethod<Object?>('check', 'passcode')),
      );
    } on PlatformException {
      return PasscodeStatus.unknown;
    }
  }

  @override
  Future<DevModeStatus> checkDevMode() async {
    try {
      return DevModeStatus.fromMap(
        _asMap(await _methods.invokeMethod<Object?>('check', 'devMode')),
      );
    } on PlatformException {
      return DevModeStatus.unknown;
    }
  }

  // One shared stream: an EventChannel supports a single native listener.
  @override
  late final Stream<VpnStatus> onVpnChanged = _vpnEvents
      .receiveBroadcastStream()
      .map((event) => VpnStatus.fromMap(_asMap(event)));

  @override
  late final Stream<ScreenshotEvent> onScreenshot = _screenshotEvents
      .receiveBroadcastStream()
      .map((event) => ScreenshotEvent.values.byName(event as String));

  @override
  late final Stream<RequestDecision> onRejectedRequest = _rejectedEvents
      .receiveBroadcastStream()
      .map((event) => RequestDecision.fromMap(_asMap(event)));

  @override
  Future<bool> setProtection(ScreenProtection protection, bool enabled) async =>
      await _methods.invokeMethod<bool>('setProtection', {
        'id': protection.name,
        'enabled': enabled,
      }) ??
      false;

  @override
  Future<bool> isProtected(ScreenProtection protection) async =>
      await _methods.invokeMethod<bool>('isProtected', protection.name) ??
      false;

  @override
  late final Stream<ScreenRecordingStatus> onScreenRecording =
      _screenRecordingEvents.receiveBroadcastStream().map(
        (event) => ScreenRecordingStatus.values.byName(event as String),
      );

  @override
  Future<ThreatStatus> checkThreat(
    SecurityThreat threat,
    SecurityConfig config,
  ) async {
    try {
      return ThreatStatus.fromMap(
        _asMap(
          await _methods.invokeMethod<Object?>('checkThreat', {
            'id': threat.name,
            'config': config.toMap(),
          }),
        ),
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
    required bool androidKeyAttestation,
    bool needsSavedKey = false,
  }) async {
    final map = (await _methods.invokeMapMethod<String, Object?>(
      'requestIntegrityProof',
      {
        'challenge': challenge,
        'cloudProjectNumber': androidCloudProjectNumber,
        if (androidKeyAttestation) 'keyAttestation': true,
        if (needsSavedKey) 'needsSavedKey': true,
      },
    ))!;
    return (
      proof: IntegrityProof(
        type: IntegrityProofType.values.byName(map['type']! as String),
        challenge: challenge,
        token: map['token']! as String,
        keyId: map['keyId'] as String?,
        keyAttestation: (map['keyAttestation'] as List?)?.cast<String>(),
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
}
