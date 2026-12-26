import 'dart:convert';

import 'security_mode.dart';
import 'security_threat.dart';
import 'server_verification.dart';

/// What your app should look like, for the checks that compare.
///
/// Everything is optional. A check without its values is `unknown`.
class SecurityConfig {
  /// Throws an [ArgumentError] if a certificate hash, [iosTeamId],
  /// [minimumIosVersion] or [recheckInterval] is not valid.
  SecurityConfig({
    this.mode = SecurityMode.production,
    this.androidPackageName,
    this.androidCertificateHashes = const [],
    this.androidStores = const [],
    this.iosBundleIds = const [],
    this.iosTeamId,
    this.trustedTime,
    this.serverVerification,
    this.threats,
    this.recheckInterval = const Duration(seconds: 30),
    this.trustedAccessibilityApps = const [],
    this.trustedKeyboards = const [],
    this.acceptedSettings = const [],
    this.minimumAndroidSdk,
    this.minimumAndroidSecurityPatch,
    this.minimumIosVersion,
  }) {
    for (final hash in androidCertificateHashes) {
      if (!_isSha256(hash)) {
        throw ArgumentError.value(
          hash,
          'androidCertificateHashes',
          'must be the base64 of a SHA-256 hash',
        );
      }
    }
    final team = iosTeamId;
    if (team != null && !RegExp(r'^[A-Z0-9]{10}$').hasMatch(team)) {
      throw ArgumentError.value(team, 'iosTeamId', 'must be 10 characters');
    }
    final version = minimumIosVersion;
    if (version != null && !RegExp(r'^\d+(\.\d+){0,2}$').hasMatch(version)) {
      throw ArgumentError.value(
        version,
        'minimumIosVersion',
        'must look like 17 or 17.4.1',
      );
    }
    final interval = recheckInterval;
    if (interval != null && interval < const Duration(seconds: 1)) {
      throw ArgumentError.value(
        interval,
        'recheckInterval',
        'must be at least one second',
      );
    }
  }

  /// Use [SecurityMode.fromBuild] to leave the app open in debug builds and in
  /// builds for testers. By default [SecurityMode.production] in every build.
  final SecurityMode mode;

  final String? androidPackageName;

  /// The base64 SHA-256 hashes of the certificates that can sign the app. With
  /// Play App Signing, this is Google's certificate and not your upload key.
  final List<String> androidCertificateHashes;

  /// The package names of stores to accept besides Google Play.
  final List<String> androidStores;

  final List<String> iosBundleIds;

  final String? iosTeamId;

  /// Reads the time from a source you trust, such as your server.
  final Future<DateTime> Function()? trustedTime;

  /// Lets your server decide some of the checks.
  final ServerVerification? serverVerification;

  /// Everything that `checkAllThreats`, `onSecurityEvent` and `startReporting`
  /// run. Name only what you want, such as `{SecurityThreat.root}`, or start from
  /// the default:
  ///
  /// ```dart
  /// threats: {
  ///   ...SecurityThreat.standard,
  ///   SecurityThreat.untrustedAccessibility,
  /// }
  /// ```
  ///
  /// By default [SecurityThreat.standard]. `checkThreat` and `onThreat` run any
  /// check you ask for.
  final Set<SecurityThreat>? threats;

  /// How often to check again while the app is open and someone listens. By
  /// default every 30 seconds. With null, the checks run again only when the app
  /// returns from the background.
  ///
  /// It is only for the checks whose answer can change while the app is open:
  /// root, hooks, debugger, ADB, Wi-Fi, location, automation, traffic
  /// interception, keyboard and accessibility services. A check that your server
  /// decides is not repeated. A short interval uses more battery.
  final Duration? recheckInterval;

  /// The package names of accessibility apps to accept from any source.
  final List<String> trustedAccessibilityApps;

  /// The package names of keyboards to accept from any source.
  final List<String> trustedKeyboards;

  /// The findings of [SecurityThreat.insecureSettings] to leave out, exactly as
  /// they are in its `details`, such as `backup` or `http:cdn.example.com`.
  final List<String> acceptedSettings;

  /// The lowest Android API level for [SecurityThreat.outdatedSystem], such as
  /// 29 for Android 10.
  final int? minimumAndroidSdk;

  /// The oldest security update for [SecurityThreat.outdatedSystem]. Only the
  /// date is used. Many honest devices are months behind.
  final DateTime? minimumAndroidSecurityPatch;

  /// The lowest iOS version for [SecurityThreat.outdatedSystem], such as
  /// `17.4`.
  final String? minimumIosVersion;

  /// What the native side needs.
  Map<String, Object?> toMap() => {
    'androidPackageName': androidPackageName,
    'androidCertificateHashes': androidCertificateHashes,
    'androidStores': androidStores,
    'iosBundleIds': iosBundleIds,
    'iosTeamId': iosTeamId,
    'trustedAccessibilityApps': trustedAccessibilityApps,
    'trustedKeyboards': trustedKeyboards,
    'acceptedSettings': acceptedSettings,
    'minimumAndroidSdk': minimumAndroidSdk,
    'minimumAndroidSecurityPatch': switch (minimumAndroidSecurityPatch) {
      final date? =>
        '${'${date.year}'.padLeft(4, '0')}-'
            '${'${date.month}'.padLeft(2, '0')}-'
            '${'${date.day}'.padLeft(2, '0')}',
      null => null,
    },
    'minimumIosVersion': minimumIosVersion,
  };

  static bool _isSha256(String text) {
    try {
      return base64.decode(text).length == 32;
    } on FormatException {
      return false;
    }
  }
}
