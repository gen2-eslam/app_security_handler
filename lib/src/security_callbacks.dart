import 'dart:async';

import 'package:flutter/foundation.dart';

import 'access_risk.dart';
import 'malware_scan.dart';
import 'request_decision.dart';
import 'security_event.dart';
import 'security_threat.dart';

/// What is different since the last result of the same check.
enum SecurityChange {
  /// The threat was found, and was not there before. Also each screenshot.
  detected,

  /// The threat was found before, and a check that ran now finds nothing.
  resolved,

  /// The first result, and nothing was found.
  clear,

  /// The same as before, with other details or from another source.
  updated,

  /// The check could not run. A threat that was found before is not resolved.
  unknown,

  /// This device does not have the check.
  unsupported,
}

/// What a callback gets: one result, and how it differs from the last one.
@immutable
class SecurityUpdate<E extends SecurityEvent> {
  @internal
  SecurityUpdate({
    required this.threat,
    required this.event,
    required this.change,
    required this.time,
  }) : status = event.threatStatus,
       platform = defaultTargetPlatform;

  final SecurityThreat threat;

  /// The result with its own type, such as [VpnEvent].
  final E event;

  final SecurityChange change;

  /// The same result in the form that all checks share.
  final ThreatStatus status;

  /// When the package got the result, from the device's clock, which can be wrong.
  /// It can be older than it looks: the same result is not reported twice. Use
  /// `checkThreat` before a sensitive action.
  final DateTime time;

  final TargetPlatform platform;

  ThreatState get state => status.state;

  ThreatSource get source => status.source;

  /// What was found, such as `file:/sbin/su`. It can name apps on the user's device
  /// or an address, so it is not in [toString].
  List<String> get details => status.details;

  /// Whether the device answered in place of your server.
  bool get isFallback => source == ThreatSource.fallback;

  /// Whether this device does not have the check at all.
  bool get isUnsupported => change == SecurityChange.unsupported;

  @override
  String toString() =>
      'SecurityUpdate(${threat.name}: ${state.name}, ${change.name}, '
      'source: ${source.name})';
}

/// Something that went wrong, for [SecurityCallbacks.onError].
@immutable
class SecurityError {
  @internal
  const SecurityError(
    this.error,
    this.stackTrace, {
    this.threat,
    this.isFromCallback = false,
  });

  final Object error;
  final StackTrace stackTrace;

  /// The check that failed, or whose callback failed. Null for the malware scan and
  /// for the callbacks that belong to no check.
  final SecurityThreat? threat;

  /// Whether one of your own callbacks threw it.
  final bool isFromCallback;

  @override
  String toString() =>
      'SecurityError(${threat?.name ?? 'other'}'
      '${isFromCallback ? ', from a callback' : ''}: ${error.runtimeType})';
}

/// The first results of all checks, for
/// [SecurityCallbacks.onInitialChecksCompleted].
///
/// That the checks are done does not mean that the device is safe: look at
/// [detected], [unknown] and [unanswered], or give [statuses] to a `RiskPolicy`.
@immutable
class SecuritySummary {
  @internal
  SecuritySummary({
    required Map<SecurityThreat, SecurityUpdate> results,
    required Set<SecurityThreat> unanswered,
    required this.wasStopped,
    this.malware,
  }) : results = Map.unmodifiable(results),
       unanswered = Set.unmodifiable(unanswered);

  final Map<SecurityThreat, SecurityUpdate> results;

  /// The checks that failed or did not answer in time.
  final Set<SecurityThreat> unanswered;

  /// Whether monitoring ended, or began again, before the checks were done.
  final bool wasStopped;

  /// Null unless `SecurityConfig.malwareRules` is set and the scan worked. Android
  /// only. An empty result only counts if [MalwareScan.sawAllApps] is true.
  final MalwareScan? malware;

  /// For `RiskPolicy.evaluate`.
  Map<SecurityThreat, ThreatStatus> get statuses =>
      results.map((threat, update) => MapEntry(threat, update.status));

  Set<SecurityThreat> get detected =>
      _having((update) => update.state == ThreatState.detected);

  /// The checks that could not run, without [unsupported].
  Set<SecurityThreat> get unknown =>
      _having((update) => update.change == SecurityChange.unknown);

  Set<SecurityThreat> get unsupported =>
      _having((update) => update.isUnsupported);

  /// Whether every check gave a result, which can also be [unknown].
  bool get isComplete => unanswered.isEmpty && !wasStopped;

  Set<SecurityThreat> _having(bool Function(SecurityUpdate) test) => {
    for (final MapEntry(:key, :value) in results.entries)
      if (test(value)) key,
  };

  @override
  String toString() =>
      'SecuritySummary(${results.length} results, ${detected.length} detected, '
      '${unknown.length} unknown, ${unsupported.length} unsupported, '
      '${unanswered.length} unanswered)';
}

/// A callback. It can be `async`.
typedef SecurityCallback<T> = FutureOr<void> Function(T value);

/// What to call when a check finds something. Everything is optional.
///
/// A callback named after a threat is called when the threat is found by the first
/// check, or later after it was gone. While it stays, nothing is called again.
/// Only [onScreenRecordingChanged] and [onOngoingCallChanged] are also called when
/// it ends, and [onScreenshot] for each screenshot.
///
/// For one result the order is: the callback of the threat, then one of
/// [onThreatDetected], [onThreatResolved], [onUnknown] and [onUnsupported], then
/// [onSecurityEvent]. The package does not wait for an `async` callback. If one
/// throws, [onError] gets it and the others go on.
///
/// Someone who controls the device can stop these calls. Let your server decide
/// about everything that matters.
@immutable
class SecurityCallbacks {
  const SecurityCallbacks({
    this.onRootDetected,
    this.onJailbreakDetected,
    this.onEmulatorDetected,
    this.onSimulatorDetected,
    this.onBootIntegrityFailed,
    this.onSecureHardwareMissing,
    this.onDeveloperModeEnabled,
    this.onAdbEnabled,
    this.onOutdatedSystem,
    this.onTimeSpoofingDetected,
    this.onDeviceBindingChanged,
    this.onDeviceIdChanged,
    this.onBiometricsChanged,
    this.onPasscodeNotSet,
    this.onHookDetected,
    this.onMemoryTamperingDetected,
    this.onDebuggerDetected,
    this.onAutomationDetected,
    this.onMultiInstanceDetected,
    this.onAppIntegrityFailed,
    this.onUnofficialStoreDetected,
    this.onObfuscationIssues,
    this.onInsecureSettings,
    this.onVpnDetected,
    this.onUnsecureWifiDetected,
    this.onTrafficInterceptionDetected,
    this.onMalwareDetected,
    this.onUntrustedAccessibilityDetected,
    this.onUntrustedKeyboardDetected,
    this.onLocationSpoofingDetected,
    this.onScreenshot,
    this.onScreenRecordingChanged,
    this.onOngoingCallChanged,
    this.onDeviceControlRisk,
    this.onScreenCaptureRisk,
    this.onOverlayRisk,
    this.onPlayProtectRisk,
    this.onUnsafeDeepLink,
    this.onUnsafeWebViewNavigation,
    this.onUnsafeWebViewMessage,
    this.onSuspiciousExternalRequest,
    this.onUntrustedCaller,
    this.onThreatDetected,
    this.onThreatResolved,
    this.onUnknown,
    this.onUnsupported,
    this.onSecurityEvent,
    this.onInitialChecksCompleted,
    this.onError,
  });

  /// [SecurityThreat.root] on Android.
  final SecurityCallback<SecurityUpdate>? onRootDetected;

  /// [SecurityThreat.root] on iOS.
  final SecurityCallback<SecurityUpdate>? onJailbreakDetected;

  /// [SecurityThreat.emulator] on Android.
  final SecurityCallback<SecurityUpdate>? onEmulatorDetected;

  /// [SecurityThreat.emulator] on iOS.
  final SecurityCallback<SecurityUpdate>? onSimulatorDetected;

  /// [SecurityThreat.bootloader]. Android only.
  final SecurityCallback<SecurityUpdate>? onBootIntegrityFailed;

  /// [SecurityThreat.secureHardwareMissing].
  final SecurityCallback<SecurityUpdate>? onSecureHardwareMissing;

  /// [SecurityThreat.devMode]. Android only.
  final SecurityCallback<SecurityUpdate<DevModeEvent>>? onDeveloperModeEnabled;

  /// [SecurityThreat.adb]. Android only.
  final SecurityCallback<SecurityUpdate>? onAdbEnabled;

  /// [SecurityThreat.outdatedSystem].
  final SecurityCallback<SecurityUpdate>? onOutdatedSystem;

  /// [SecurityThreat.timeSpoofing].
  final SecurityCallback<SecurityUpdate>? onTimeSpoofingDetected;

  /// [SecurityThreat.deviceBinding].
  final SecurityCallback<SecurityUpdate>? onDeviceBindingChanged;

  /// [SecurityThreat.deviceIdChanged]. iOS only.
  final SecurityCallback<SecurityUpdate>? onDeviceIdChanged;

  /// [SecurityThreat.biometricsChanged].
  final SecurityCallback<SecurityUpdate>? onBiometricsChanged;

  /// [SecurityThreat.passcodeNotSet].
  final SecurityCallback<SecurityUpdate<PasscodeEvent>>? onPasscodeNotSet;

  /// [SecurityThreat.hooks], also for code that was changed in memory.
  final SecurityCallback<SecurityUpdate>? onHookDetected;

  /// [SecurityThreat.memoryTampering]. The same change often also calls
  /// [onHookDetected]. `MemoryIntegrityReport.of(update.status)` has the findings.
  final SecurityCallback<SecurityUpdate>? onMemoryTamperingDetected;

  /// [SecurityThreat.debugger].
  final SecurityCallback<SecurityUpdate>? onDebuggerDetected;

  /// [SecurityThreat.automation]. Android only.
  final SecurityCallback<SecurityUpdate>? onAutomationDetected;

  /// [SecurityThreat.multiInstance]. Android only.
  final SecurityCallback<SecurityUpdate>? onMultiInstanceDetected;

  /// [SecurityThreat.appIntegrity].
  final SecurityCallback<SecurityUpdate>? onAppIntegrityFailed;

  /// [SecurityThreat.unofficialStore].
  final SecurityCallback<SecurityUpdate>? onUnofficialStoreDetected;

  /// [SecurityThreat.obfuscationIssues].
  final SecurityCallback<SecurityUpdate>? onObfuscationIssues;

  /// [SecurityThreat.insecureSettings].
  final SecurityCallback<SecurityUpdate>? onInsecureSettings;

  /// [SecurityThreat.vpn].
  final SecurityCallback<SecurityUpdate<VpnEvent>>? onVpnDetected;

  /// [SecurityThreat.unsecureWifi]. Android only.
  final SecurityCallback<SecurityUpdate>? onUnsecureWifiDetected;

  /// [SecurityThreat.trafficInterception].
  final SecurityCallback<SecurityUpdate>? onTrafficInterceptionDetected;

  /// When the scan at the start finds an app. It only runs if
  /// `SecurityConfig.malwareRules` is set. Android only.
  final SecurityCallback<MalwareScan>? onMalwareDetected;

  /// [SecurityThreat.untrustedAccessibility]. Android only.
  final SecurityCallback<SecurityUpdate>? onUntrustedAccessibilityDetected;

  /// [SecurityThreat.untrustedKeyboard]. Android only.
  final SecurityCallback<SecurityUpdate>? onUntrustedKeyboardDetected;

  /// [SecurityThreat.locationSpoofing].
  final SecurityCallback<SecurityUpdate>? onLocationSpoofingDetected;

  /// [SecurityThreat.screenshot], each time.
  final SecurityCallback<SecurityUpdate<ScreenshotTakenEvent>>? onScreenshot;

  /// [SecurityThreat.screenRecording], when it starts and when it ends.
  final SecurityCallback<SecurityUpdate<ScreenRecordingEvent>>?
  onScreenRecordingChanged;

  /// [SecurityThreat.ongoingCall], when it starts and when it ends. Android only.
  final SecurityCallback<SecurityUpdate<OngoingCallEvent>>?
  onOngoingCallChanged;

  /// Another Android app could control the device, as your server read it from
  /// Google's proof. Like the next three, it is no threat and no proof of an attack:
  /// honest remote support can cause it. It needs `serverVerification`, and a server
  /// that sends `accessRisk`. See `doc/app_access_risk.md`.
  ///
  /// It is called once, until a newer proof does not have it any more.
  final SecurityCallback<AccessRiskReport>? onDeviceControlRisk;

  /// Another Android app could see the screen.
  final SecurityCallback<AccessRiskReport>? onScreenCaptureRisk;

  /// Another Android app could draw over the app.
  final SecurityCallback<AccessRiskReport>? onOverlayRisk;

  /// Play Protect found harmful apps. Not called if it is only turned off.
  final SecurityCallback<AccessRiskReport>? onPlayProtectRisk;

  /// `validateDeepLink`, or the app's own iOS code, rejected a link. Like the next four, it says nothing about
  /// the device and is no proof of an attack, so it does not call
  /// [onThreatDetected] or [onSecurityEvent].
  final SecurityCallback<RequestDecision>? onUnsafeDeepLink;

  /// `validateWebViewNavigation`, or the app's own iOS code, rejected an address.
  final SecurityCallback<RequestDecision>? onUnsafeWebViewNavigation;

  /// `validateWebViewMessage`, or the app's own iOS code, rejected a message.
  final SecurityCallback<RequestDecision>? onUnsafeWebViewMessage;

  /// The app's own Android code rejected an intent or a broadcast, and gave the
  /// decision of `IntentPolicy` to `RejectedRequests.report`.
  final SecurityCallback<RequestDecision>? onSuspiciousExternalRequest;

  /// The same for another app that `CallerPolicy` rejected.
  final SecurityCallback<RequestDecision>? onUntrustedCaller;

  /// For each threat that is found.
  final SecurityCallback<SecurityUpdate>? onThreatDetected;

  /// A threat that was found is gone. Never because a check could not run.
  final SecurityCallback<SecurityUpdate>? onThreatResolved;

  /// A check could not run. It is not safe, and not a finding.
  final SecurityCallback<SecurityUpdate>? onUnknown;

  /// This device does not have the check.
  final SecurityCallback<SecurityUpdate>? onUnsupported;

  /// For each result, whatever it is.
  final SecurityCallback<SecurityUpdate>? onSecurityEvent;

  /// Once after each start, when every check has answered or its time is over. Not
  /// if monitoring is stopped before.
  final SecurityCallback<SecuritySummary>? onInitialChecksCompleted;

  /// A check failed, or one of these callbacks threw. Without it, an error of your
  /// own callbacks is an uncaught error, so that it does not stay hidden.
  final SecurityCallback<SecurityError>? onError;

  /// The threats that have a callback of their own on this platform.
  @internal
  Set<SecurityThreat> get threats => {
    for (final threat in SecurityThreat.values)
      if (_of(threat) != null) threat,
  };

  /// Calls what belongs to [update], in the documented order.
  @internal
  Iterable<FutureOr<void> Function()> callsFor(SecurityUpdate update) sync* {
    final isChange =
        update.change == SecurityChange.detected ||
        update.change == SecurityChange.resolved &&
            (update.threat == SecurityThreat.screenRecording ||
                update.threat == SecurityThreat.ongoingCall);
    final own = isChange ? _call(update) : null;
    if (own != null) yield own;
    final general = switch (update.change) {
      SecurityChange.detected => onThreatDetected,
      SecurityChange.resolved => onThreatResolved,
      SecurityChange.unknown => onUnknown,
      SecurityChange.unsupported => onUnsupported,
      SecurityChange.clear || SecurityChange.updated => null,
    };
    if (general != null) yield () => general(update);
    final every = onSecurityEvent;
    if (every != null) yield () => every(update);
  }

  /// Whether the app wants to know about rejected requests.
  @internal
  bool get hasRequestCallback =>
      RequestKind.values.any((kind) => requestCallback(kind) != null);

  @internal
  bool get hasRiskCallback =>
      AccessRiskKind.values.any((kind) => riskCallback(kind) != null);

  @internal
  SecurityCallback<AccessRiskReport>? riskCallback(AccessRiskKind kind) =>
      switch (kind) {
        AccessRiskKind.control => onDeviceControlRisk,
        AccessRiskKind.capture => onScreenCaptureRisk,
        AccessRiskKind.overlay => onOverlayRisk,
        AccessRiskKind.playProtect => onPlayProtectRisk,
      };

  @internal
  SecurityCallback<RequestDecision>? requestCallback(RequestKind kind) =>
      switch (kind) {
        RequestKind.deepLink => onUnsafeDeepLink,
        RequestKind.webNavigation => onUnsafeWebViewNavigation,
        RequestKind.webMessage => onUnsafeWebViewMessage,
        RequestKind.externalRequest => onSuspiciousExternalRequest,
        RequestKind.caller => onUntrustedCaller,
      };

  FutureOr<void> Function()? _call(SecurityUpdate update) {
    FutureOr<void> Function()? typed<E extends SecurityEvent>(
      SecurityCallback<SecurityUpdate<E>>? callback,
    ) => callback == null ? null : () => callback(update as SecurityUpdate<E>);
    return switch (update.threat) {
      SecurityThreat.devMode => typed(onDeveloperModeEnabled),
      SecurityThreat.passcodeNotSet => typed(onPasscodeNotSet),
      SecurityThreat.vpn => typed(onVpnDetected),
      SecurityThreat.screenshot => typed(onScreenshot),
      SecurityThreat.screenRecording => typed(onScreenRecordingChanged),
      SecurityThreat.ongoingCall => typed(onOngoingCallChanged),
      _ => typed(_of(update.threat) as SecurityCallback<SecurityUpdate>?),
    };
  }

  Function? _of(SecurityThreat threat) {
    final isIos = defaultTargetPlatform == TargetPlatform.iOS;
    return switch (threat) {
      SecurityThreat.root => isIos ? onJailbreakDetected : onRootDetected,
      SecurityThreat.emulator =>
        isIos ? onSimulatorDetected : onEmulatorDetected,
      SecurityThreat.hooks => onHookDetected,
      SecurityThreat.memoryTampering => onMemoryTamperingDetected,
      SecurityThreat.debugger => onDebuggerDetected,
      SecurityThreat.appIntegrity => onAppIntegrityFailed,
      SecurityThreat.unofficialStore => onUnofficialStoreDetected,
      SecurityThreat.secureHardwareMissing => onSecureHardwareMissing,
      SecurityThreat.deviceBinding => onDeviceBindingChanged,
      SecurityThreat.deviceIdChanged => onDeviceIdChanged,
      SecurityThreat.timeSpoofing => onTimeSpoofingDetected,
      SecurityThreat.adb => onAdbEnabled,
      SecurityThreat.obfuscationIssues => onObfuscationIssues,
      SecurityThreat.multiInstance => onMultiInstanceDetected,
      SecurityThreat.unsecureWifi => onUnsecureWifiDetected,
      SecurityThreat.locationSpoofing => onLocationSpoofingDetected,
      SecurityThreat.automation => onAutomationDetected,
      SecurityThreat.bootloader => onBootIntegrityFailed,
      SecurityThreat.untrustedAccessibility => onUntrustedAccessibilityDetected,
      SecurityThreat.biometricsChanged => onBiometricsChanged,
      SecurityThreat.outdatedSystem => onOutdatedSystem,
      SecurityThreat.insecureSettings => onInsecureSettings,
      SecurityThreat.trafficInterception => onTrafficInterceptionDetected,
      SecurityThreat.untrustedKeyboard => onUntrustedKeyboardDetected,
      SecurityThreat.vpn => onVpnDetected,
      SecurityThreat.passcodeNotSet => onPasscodeNotSet,
      SecurityThreat.devMode => onDeveloperModeEnabled,
      SecurityThreat.screenshot => onScreenshot,
      SecurityThreat.screenRecording => onScreenRecordingChanged,
      SecurityThreat.ongoingCall => onOngoingCallChanged,
    };
  }
}
