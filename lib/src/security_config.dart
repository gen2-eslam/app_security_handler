import 'dart:convert';

import 'server_verification.dart';

/// What your app should look like, for the checks that compare.
///
/// Everything is optional. A check without its values is `unknown`.
class SecurityConfig {
  /// Throws an [ArgumentError] if a certificate hash or [iosTeamId] is not
  /// valid.
  SecurityConfig({
    this.androidPackageName,
    this.androidCertificateHashes = const [],
    this.androidStores = const [],
    this.iosBundleIds = const [],
    this.iosTeamId,
    this.trustedTime,
    this.serverVerification,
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
  }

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

  /// What the native side needs.
  Map<String, Object?> toMap() => {
    'androidPackageName': androidPackageName,
    'androidCertificateHashes': androidCertificateHashes,
    'androidStores': androidStores,
    'iosBundleIds': iosBundleIds,
    'iosTeamId': iosTeamId,
  };

  static bool _isSha256(String text) {
    try {
      return base64.decode(text).length == 32;
    } on FormatException {
      return false;
    }
  }
}
