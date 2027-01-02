import 'package:flutter/foundation.dart';

/// A sign that the device or the app is not safe.
enum SecurityThreat {
  /// The device is rooted or jailbroken.
  root(repeats: true, byServer: true),

  /// A hooking framework such as Frida or LSPosed is inside the app, or code was
  /// changed in memory. Then `details` has the library, such as `code:libc.so`.
  hooks(repeats: true),

  /// A debugger is attached. On Android, also that the app allows one, so debug
  /// builds are always reported.
  debugger(repeats: true),

  /// The app runs in an emulator or the iOS Simulator.
  emulator(byServer: true),

  /// The app does not have the name or signature given to `configure`. It is
  /// unknown until you configure it.
  appIntegrity(byServer: true),

  /// The app was not installed from Google Play, a store given to `configure`,
  /// the App Store or TestFlight.
  unofficialStore(byServer: true),

  /// The device keeps keys in software instead of secure hardware.
  secureHardwareMissing,

  /// The app's data came from another device, for example from a backup.
  /// A new phone causes that too. Not in [standard].
  deviceBinding,

  /// The app was removed and installed again, which honest users do too. iOS only.
  /// Not in [standard].
  deviceIdChanged,

  /// The device's clock is more than five minutes wrong. On iOS, and on Android
  /// 12 or older, it needs `trustedTime` in `configure`.
  timeSpoofing,

  /// USB or wireless debugging is on. Android only.
  adb(repeats: true),

  /// The app was built without obfuscation: the Dart code on both platforms, and
  /// the Java and Kotlin code on Android. Debug builds are always reported.
  /// It is about your build and not about the user. Not in [standard].
  obfuscationIssues,

  /// The app runs inside a cloning app such as Parallel Space. Android only.
  multiInstance,

  /// The Wi-Fi is open or uses WEP. Android 12 or later only.
  unsecureWifi(repeats: true),

  /// An app or a computer supplied the last known location. Only if your app
  /// already has the location permission.
  locationSpoofing(repeats: true),

  /// A tool such as Appium is installed, or a test drives the app. Android only.
  automation(repeats: true),

  /// The bootloader is unlocked, Android was changed, or the key that proves
  /// otherwise is revoked. Android only.
  ///
  /// It downloads Google's list of revoked keys at most once a day, and is
  /// unknown without it.
  bootloader(byServer: true),

  /// An accessibility service is on that is not part of the system, not from
  /// Google Play or a store given to `configure`, and not in
  /// `trustedAccessibilityApps`. Malware uses such services to read the screen
  /// and tap for the user. Android only. Not in [standard].
  untrustedAccessibility(repeats: true),

  /// A fingerprint or face was added, or all of them were removed, since the
  /// first check. It stays detected until you call `trustCurrentDevice`. Not in
  /// [standard].
  biometricsChanged,

  /// The system or its security update is older than the minimum given to
  /// `configure`, and unknown without one. Not in [standard].
  outdatedSystem,

  /// The app's own settings make it easier to attack: Android may back up its data,
  /// plain http is allowed, other apps can open its parts, or iOS shares its files.
  /// It is about your build and not about the user, so look at it while you develop.
  /// Accept a setting that you need with `acceptedSettings`. Not in [standard].
  insecureSettings,

  /// Someone may be able to read the device's traffic: it uses a proxy or, on
  /// Android, trusts a certificate authority that was added to it. Companies and
  /// schools do that too, so use `pinnedHttpClient` to stop it. iOS does not tell
  /// apps about added certificates. Not in [standard].
  trafficInterception(repeats: true),

  /// The user's keyboard is not part of the system, not from Google Play or a store
  /// given to `configure`, and not in `trustedKeyboards`. It can read everything
  /// that the user types. Android only: on iOS, use
  /// `setThirdPartyKeyboardBlocking`. Not in [standard].
  untrustedKeyboard(repeats: true),

  /// The app's own code, or a table that leads to it, was changed in memory, or lost
  /// its protection. [hooks] finds most of it too, and also looks for known tools. This
  /// check needs no known tool, looks at more, and tells what it could not see:
  /// `checkMemoryIntegrity` has that with types. Not in [standard].
  memoryTampering(repeats: true),

  /// A VPN is running. `details` has its network interfaces. `checkVpn` answers
  /// with a type of its own.
  vpn,

  /// The device has no passcode, PIN, pattern or password. Like `checkPasscode`.
  passcodeNotSet,

  /// The developer options are on. Android only. Like `checkDevMode`.
  devMode,

  /// The user took a screenshot. It is reported each time and never becomes
  /// `notDetected`. Android 14 and later tell the user that the app detected it.
  /// Like `onScreenshot`.
  ///
  /// Only for `onThreat` and `onSecurityEvent`: there is nothing to check at
  /// other times.
  screenshot(onlyEvents: true),

  /// The app is being recorded. Like `onScreenRecording`, and only for `onThreat`
  /// and `onSecurityEvent`.
  screenRecording(onlyEvents: true),

  /// The user is on a phone or internet call. Android only. Like `onOngoingCall`,
  /// and only for `onThreat` and `onSecurityEvent`.
  ongoingCall(onlyEvents: true);

  const SecurityThreat({
    this.repeats = false,
    this.byServer = false,
    this.onlyEvents = false,
  });

  /// Whether the answer can change while the app is open, so that
  /// `SecurityConfig.recheckInterval` counts. The others are slow, ask your
  /// server, or need the user to leave the app first.
  @internal
  final bool repeats;

  /// Whether `ServerVerification` can decide it.
  @internal
  final bool byServer;

  /// Whether it is only known when it happens, so that there is nothing to check.
  @internal
  final bool onlyEvents;

  /// The checks that run when `SecurityConfig.threats` is not set.
  static const Set<SecurityThreat> standard = {
    root,
    hooks,
    debugger,
    emulator,
    appIntegrity,
    unofficialStore,
    secureHardwareMissing,
    timeSpoofing,
    adb,
    multiInstance,
    unsecureWifi,
    locationSpoofing,
    automation,
    bootloader,
    vpn,
    passcodeNotSet,
    devMode,
    screenshot,
    screenRecording,
    ongoingCall,
  };
}

/// Whether a [SecurityThreat] was found.
enum ThreatState {
  /// The threat was found.
  detected,

  /// The check ran and found nothing. A tool that hides itself can cause this
  /// too.
  notDetected,

  /// The check could not run, or the platform does not have it. Do not treat it
  /// as [notDetected].
  unknown,
}

/// Who decided the state of a [SecurityThreat].
enum ThreatSource {
  /// A check on the device.
  local,

  /// Your server, through `ServerVerification`.
  server,

  /// A check on the device, because your server gave no verdict on a threat that it
  /// should decide. Someone can block the network to cause this.
  fallback,
}

/// Why a result is a [ThreatSource.fallback].
enum FallbackReason {
  /// There was no answer: no network, an error, or it took too long.
  ///
  /// A good verdict that got too old and could not be renewed ends here too.
  unreachable,

  /// Your server answered without any verdict.
  noVerdict,

  /// Your server judged something else, but not this threat, although
  /// `ServerVerification.decides` has it.
  notJudged,
}

/// The result of checking one [SecurityThreat].
@immutable
class ThreatStatus {
  const ThreatStatus(
    this.state, {
    this.details = const [],
    this.source = ThreatSource.local,
    this.fallbackReason,
    this.checkedAt,
  });

  /// Reads the map sent by the native side. Anything unexpected becomes
  /// [ThreatState.unknown].
  factory ThreatStatus.fromMap(Map<Object?, Object?>? map) {
    final details = map?['details'];
    return ThreatStatus(
      switch (map?['state']) {
        'active' => ThreatState.detected,
        'inactive' => ThreatState.notDetected,
        _ => ThreatState.unknown,
      },
      details: details is List
          ? List.unmodifiable(details.whereType<String>())
          : const [],
    );
  }

  final ThreatState state;

  /// What was found, such as `file:/sbin/su`, or why the state is unknown.
  ///
  /// Log it to tell real threats from false positives. The text can change
  /// between versions, so do not build logic on it.
  final List<String> details;

  final ThreatSource source;

  /// Only for [ThreatSource.fallback]. Like [checkedAt], it does not count for `==`.
  final FallbackReason? fallbackReason;

  /// When the check ran or your server gave the verdict, from the device's clock,
  /// which can be wrong. Null if nobody noted it.
  ///
  /// It does not count for `==`: the same answer at another time is no change.
  final DateTime? checkedAt;

  /// The same result, with the time of the check.
  @internal
  ThreatStatus at(DateTime time) => ThreatStatus(
    state,
    details: details,
    source: source,
    fallbackReason: fallbackReason,
    checkedAt: time,
  );

  @override
  bool operator ==(Object other) =>
      other is ThreatStatus &&
      other.state == state &&
      other.source == source &&
      listEquals(other.details, details);

  @override
  int get hashCode => Object.hash(state, source, Object.hashAll(details));

  @override
  String toString() =>
      'ThreatStatus(${state.name}, details: $details, source: ${source.name})';
}

/// Whether [status] means that this device does not have the check at all, and not
/// that the check failed.
@internal
bool isUnsupported(SecurityThreat threat, ThreatStatus status) =>
    status.state == ThreatState.unknown &&
    (status.details.contains('notSupported') ||
        status.details.contains('onlyEvents')) &&
    // Android has this check, so a device that cannot answer it is a gap.
    !(threat == SecurityThreat.bootloader &&
        defaultTargetPlatform == TargetPlatform.android);
