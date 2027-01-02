import 'dart:convert';

import 'package:flutter/foundation.dart';

import 'malware_scan.dart';
import 'security_mode.dart';
import 'security_threat.dart';
import 'server_verification.dart';

/// What your app should look like, for the checks that compare.
///
/// Everything is optional. A check without its values is `unknown`. Later changes of
/// the lists that you pass have no effect.
class SecurityConfig {
  /// Throws an [ArgumentError] if a certificate hash, also one of a trusted app,
  /// a boot key, [iosTeamId], [minimumIosVersion] or [recheckInterval] is not
  /// valid.
  SecurityConfig({
    this.mode = SecurityMode.production,
    this.androidPackageName,
    List<String> androidCertificateHashes = const [],
    List<String> androidStores = const [],
    List<String> iosBundleIds = const [],
    this.iosTeamId,
    this.trustedTime,
    this.serverVerification,
    Set<SecurityThreat>? threats,
    this.malwareRules,
    this.recheckInterval = const Duration(seconds: 30),
    List<String> trustedAccessibilityApps = const [],
    List<String> trustedKeyboards = const [],
    List<String> acceptedSettings = const [],
    this.minimumAndroidSdk,
    this.minimumAndroidSecurityPatch,
    this.minimumIosVersion,
    List<String> trustedAndroidBootKeys = const [],
    this.acceptCustomAndroidSystem = false,
  }) : androidCertificateHashes = List.unmodifiable(androidCertificateHashes),
       androidStores = List.unmodifiable(androidStores),
       iosBundleIds = List.unmodifiable(iosBundleIds),
       threats = threats == null ? null : Set.unmodifiable(threats),
       trustedAccessibilityApps = List.unmodifiable(trustedAccessibilityApps),
       trustedKeyboards = List.unmodifiable(trustedKeyboards),
       acceptedSettings = List.unmodifiable(acceptedSettings),
       trustedAndroidBootKeys = List.unmodifiable(trustedAndroidBootKeys) {
    for (final hash in androidCertificateHashes) {
      if (!_isSha256(hash)) {
        throw ArgumentError.value(
          hash,
          'androidCertificateHashes',
          'must be the base64 of a SHA-256 hash',
        );
      }
    }
    for (final key in trustedAndroidBootKeys) {
      if (!RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(key)) {
        throw ArgumentError.value(
          key,
          'trustedAndroidBootKeys',
          'must be a SHA-256 hash as 64 hex characters',
        );
      }
    }
    for (final app in [...trustedAccessibilityApps, ...trustedKeyboards]) {
      final colon = app.indexOf(':');
      if (colon >= 0 && !_isSha256(app.substring(colon + 1))) {
        throw ArgumentError.value(
          app,
          'trustedAccessibilityApps or trustedKeyboards',
          'must have the base64 of a SHA-256 hash after the colon',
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

  /// Scans the installed apps once each time that monitoring starts, and gives what
  /// it finds to `SecurityCallbacks.onMalwareDetected`. Android only, and off by
  /// default: it takes longer than the checks and needs entries in your manifest,
  /// see `doc/malware_scan.md`.
  final MalwareRules? malwareRules;

  /// How often to check again while the app is open and someone listens. By
  /// default every 30 seconds. With null, the checks run again only when the app
  /// returns from the background.
  ///
  /// It is only for the checks whose answer can change while the app is open:
  /// root, hooks, debugger, ADB, Wi-Fi, location, automation, traffic
  /// interception, keyboard and accessibility services. Your server is not
  /// asked each time: a check that it decides uses its last verdict, or the device
  /// answers. Only a good verdict older than an hour, or than
  /// `ServerVerification.reuseFor` if that is longer, is asked for again. A short
  /// interval uses more battery.
  final Duration? recheckInterval;

  /// The package names of accessibility apps to accept from any source.
  ///
  /// Another app can use the same name. To accept only the real one, add a colon
  /// and the base64 SHA-256 hash of its certificate, like those in
  /// [androidCertificateHashes]: `com.example.reader:<hash>`.
  final List<String> trustedAccessibilityApps;

  /// The package names of keyboards to accept from any source, if you want with
  /// a hash as in [trustedAccessibilityApps].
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

  /// The keys of other Android systems to accept in [SecurityThreat.bootloader],
  /// as the 64 hex characters that their makers publish, such as those of
  /// GrapheneOS.
  ///
  /// The bootloader must still be locked, and the hardware must prove all of it.
  /// The server's verdict does not use this.
  final List<String> trustedAndroidBootKeys;

  /// Whether [SecurityThreat.root] accepts an Android system that people built
  /// themselves: test keys and a debuggable build are then no finding. Everything
  /// else still is.
  ///
  /// Such systems often allow root, so leave it off unless your users need them.
  final bool acceptCustomAndroidSystem;

  /// Mistakes that are allowed but surely not wanted, in words for developers. Empty
  /// if there are none. Debug builds print them.
  List<String> get problems => [
    ...mistakes,
    for (final threat in threats ?? const <SecurityThreat>{})
      if (missingFor(threat) case final missing?)
        if (!threat.byServer ||
            !(serverVerification?.isOnThisPlatform ?? false))
          '${threat.name} needs $missing',
  ];

  /// [problems] without the values that are missing. The check itself tells about
  /// those when it runs.
  @internal
  List<String> get mistakes => [
    if (kReleaseMode && mode == SecurityMode.testing)
      'This release build is in testing mode, so SecurityGate never locks',
    if (androidPackageName?.trim().isEmpty ?? false)
      'androidPackageName is empty',
    for (final (name, values) in [
      ('androidStores', androidStores),
      ('iosBundleIds', iosBundleIds),
      ('trustedAccessibilityApps', trustedAccessibilityApps),
      ('trustedKeyboards', trustedKeyboards),
      ('acceptedSettings', acceptedSettings),
    ])
      if (values.any((value) => value.trim().isEmpty))
        '$name has an empty text',
    if (minimumAndroidSdk case final sdk? when sdk < 30)
      'minimumAndroidSdk is $sdk, but this package needs 30 already',
    if (threats?.isEmpty ?? false) 'threats is empty, so no check runs',
  ];

  /// The values that [threat] needs on this platform and does not have.
  @internal
  String? missingFor(SecurityThreat threat) {
    final isAndroid = defaultTargetPlatform == TargetPlatform.android;
    return switch (threat) {
      SecurityThreat.appIntegrity when isAndroid =>
        androidPackageName == null && androidCertificateHashes.isEmpty
            ? 'androidPackageName and androidCertificateHashes'
            : null,
      SecurityThreat.appIntegrity =>
        iosBundleIds.isEmpty && iosTeamId == null
            ? 'iosBundleIds and iosTeamId'
            : null,
      SecurityThreat.outdatedSystem when isAndroid =>
        minimumAndroidSdk == null && minimumAndroidSecurityPatch == null
            ? 'minimumAndroidSdk or minimumAndroidSecurityPatch'
            : null,
      SecurityThreat.outdatedSystem =>
        minimumIosVersion == null ? 'minimumIosVersion' : null,
      _ => null,
    };
  }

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
    'trustedAndroidBootKeys': trustedAndroidBootKeys,
    'acceptCustomAndroidSystem': acceptCustomAndroidSystem,
  };

  static bool _isSha256(String text) {
    try {
      return base64.decode(text).length == 32;
    } on FormatException {
      return false;
    }
  }
}
