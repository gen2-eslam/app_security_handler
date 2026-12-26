import 'package:flutter/services.dart';

import '../dev_mode_status.dart';
import '../passcode_status.dart';
import '../screen_recording_status.dart';
import '../screenshot_event.dart';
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
}
