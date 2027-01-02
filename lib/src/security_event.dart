import 'package:flutter/foundation.dart';

import 'call_state.dart';
import 'dev_mode_status.dart';
import 'passcode_status.dart';
import 'screen_recording_status.dart';
import 'screenshot_event.dart';
import 'security_threat.dart';
import 'vpn_status.dart';

/// What `onSecurityEvent` reports: the result of one check.
///
/// Use [name] and [state] to treat all checks alike, or a `switch` on the type
/// for the details of each.
@immutable
sealed class SecurityEvent {
  const SecurityEvent();

  /// The check, such as `root` or `vpn`.
  String get name;

  /// Whether the check found what it looks for. [ThreatState.unknown] is not
  /// safe: the check could not run, or this device does not have it.
  ThreatState get state;

  @override
  String toString() => 'SecurityEvent($name: ${state.name})';
}

/// A [SecurityThreat] that has no event type of its own.
final class ThreatEvent extends SecurityEvent {
  const ThreatEvent(this.threat, this.status);

  final SecurityThreat threat;
  final ThreatStatus status;

  @override
  String get name => threat.name;

  @override
  ThreatState get state => status.state;
}

/// Detected while a VPN is running.
final class VpnEvent extends SecurityEvent {
  const VpnEvent(this.status);

  final VpnStatus status;

  @override
  String get name => 'vpn';

  @override
  ThreatState get state => switch (status.state) {
    VpnState.active => ThreatState.detected,
    VpnState.inactive => ThreatState.notDetected,
    VpnState.unknown => ThreatState.unknown,
  };
}

/// Detected if the device has no passcode.
final class PasscodeEvent extends SecurityEvent {
  const PasscodeEvent(this.status);

  final PasscodeStatus status;

  @override
  String get name => 'passcodeNotSet';

  @override
  ThreatState get state => switch (status) {
    PasscodeStatus.notSet => ThreatState.detected,
    PasscodeStatus.enabled => ThreatState.notDetected,
    PasscodeStatus.unknown => ThreatState.unknown,
  };
}

/// Detected while the developer options are on.
final class DevModeEvent extends SecurityEvent {
  const DevModeEvent(this.status);

  final DevModeStatus status;

  @override
  String get name => 'devMode';

  @override
  ThreatState get state => switch (status) {
    DevModeStatus.enabled => ThreatState.detected,
    DevModeStatus.disabled => ThreatState.notDetected,
    DevModeStatus.unknown => ThreatState.unknown,
  };
}

/// Detected each time the user takes a screenshot. It is never
/// [ThreatState.notDetected].
final class ScreenshotTakenEvent extends SecurityEvent {
  const ScreenshotTakenEvent(this.event);

  final ScreenshotEvent event;

  @override
  String get name => 'screenshot';

  @override
  ThreatState get state => switch (event) {
    ScreenshotEvent.taken => ThreatState.detected,
    ScreenshotEvent.unsupported => ThreatState.unknown,
  };
}

/// Detected while the app is being recorded.
final class ScreenRecordingEvent extends SecurityEvent {
  const ScreenRecordingEvent(this.status);

  final ScreenRecordingStatus status;

  @override
  String get name => 'screenRecording';

  @override
  ThreatState get state => switch (status) {
    ScreenRecordingStatus.recording => ThreatState.detected,
    ScreenRecordingStatus.notRecording => ThreatState.notDetected,
    ScreenRecordingStatus.unsupported => ThreatState.unknown,
  };
}

/// Detected during a phone or internet call. Android only.
final class OngoingCallEvent extends SecurityEvent {
  const OngoingCallEvent(this.call);

  final CallState call;

  @override
  String get name => 'ongoingCall';

  @override
  ThreatState get state => switch (call) {
    CallState.started || CallState.ongoing => ThreatState.detected,
    CallState.stopped => ThreatState.notDetected,
  };
}

/// The same result in the form that all checks share.
extension SecurityEventStatus on SecurityEvent {
  ThreatStatus get threatStatus => switch (this) {
    ThreatEvent(:final status) => status,
    VpnEvent(:final status) => ThreatStatus(state, details: status.interfaces),
    ScreenshotTakenEvent(event: ScreenshotEvent.unsupported) ||
    ScreenRecordingEvent(
      status: ScreenRecordingStatus.unsupported,
    ) => const ThreatStatus(ThreatState.unknown, details: ['notSupported']),
    // iOS has no public API for it.
    DevModeEvent(status: DevModeStatus.unknown)
        when defaultTargetPlatform == TargetPlatform.iOS =>
      const ThreatStatus(ThreatState.unknown, details: ['notSupported']),
    _ => ThreatStatus(state),
  };
}
