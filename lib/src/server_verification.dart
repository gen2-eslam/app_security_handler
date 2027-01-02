import 'dart:async';

import 'package:flutter/foundation.dart';

/// Lets your server judge the app and the device, with Play Integrity on
/// Android and App Attest on iOS.
///
/// Optional. The server then answers instead of the local checks for
/// `appIntegrity`, `unofficialStore`, `root`, `bootloader` and `emulator`. If it
/// gives no answer, or cannot be reached, the local checks run as before. Only a
/// bad verdict stays until the server gives another one.
///
/// See `doc/server_verification.md` for what the server has to do.
class ServerVerification {
  /// Throws an [ArgumentError] if neither platform is turned on.
  ServerVerification({
    required this.challenge,
    required this.verify,
    this.androidCloudProjectNumber,
    this.androidKeyAttestation = false,
    this.iosAppAttest = false,
    this.timeout = const Duration(seconds: 15),
    this.reuseFor = const Duration(minutes: 10),
    this.onFailure,
  }) {
    if (androidCloudProjectNumber == null && !iosAppAttest) {
      throw ArgumentError('Set androidCloudProjectNumber or iosAppAttest');
    }
    if (androidKeyAttestation && androidCloudProjectNumber == null) {
      throw ArgumentError(
        'androidKeyAttestation needs androidCloudProjectNumber',
      );
    }
  }

  /// Gets a random text from your server, of at least 16 characters. The server
  /// must accept it only once.
  final Future<String> Function() challenge;

  /// Sends the proof to your server and returns its verdict. Throw if the server
  /// gave no answer.
  final Future<ServerVerdict> Function(IntegrityProof proof) verify;

  /// The number of the Google Cloud project that is linked in the Play Console.
  /// Without it, Android only uses the local checks.
  final int? androidCloudProjectNumber;

  /// Also sends what the secure hardware of an Android device says about it, in
  /// [IntegrityProof.keyAttestation]. Your server has to check it.
  ///
  /// Only works together with [androidCloudProjectNumber].
  final bool androidKeyAttestation;

  /// Needs the App Attest capability in Xcode. Without it, iOS only uses the
  /// local checks.
  final bool iosAppAttest;

  /// For everything together: the challenge, the proof and the verdict.
  final Duration timeout;

  /// How long `onThreat` and `checkAllThreats` use the same verdict again, to
  /// save Google's daily quota. `checkThreat` always asks the server.
  final Duration reuseFor;

  /// Called when the local checks had to take over. Log it, or a mistake in the
  /// setup stays hidden.
  final void Function(Object error)? onFailure;

  bool get isOnThisPlatform => switch (defaultTargetPlatform) {
    TargetPlatform.android => androidCloudProjectNumber != null,
    TargetPlatform.iOS => iosAppAttest,
    _ => false,
  };
}

/// What your server found. Null means that it does not know, so the local check
/// decides. If it knows nothing at all, that is a `ThreatSource.fallback`.
@immutable
class ServerVerdict {
  const ServerVerdict({
    this.isAppGenuine,
    this.isDeviceGenuine,
    this.isFromStore,
    this.isBootGenuine,
    this.isAppAttestKeySaved,
  });

  /// Reads the names of the fields from JSON. A missing one is null.
  ///
  /// Throws a [TypeError] if a field is not a bool.
  factory ServerVerdict.fromJson(Map<String, Object?> json) => ServerVerdict(
    isAppGenuine: json['isAppGenuine'] as bool?,
    isDeviceGenuine: json['isDeviceGenuine'] as bool?,
    isFromStore: json['isFromStore'] as bool?,
    isBootGenuine: json['isBootGenuine'] as bool?,
    isAppAttestKeySaved: json['isAppAttestKeySaved'] as bool?,
  );

  /// Decides `appIntegrity`. On iOS, anything but true also makes the next
  /// check register a new App Attest key. The exception is null together with
  /// [isAppAttestKeySaved].
  final bool? isAppGenuine;

  /// Decides `root`, `bootloader` and `emulator` together, because Google does
  /// not say which one is wrong. App Attest does not answer this.
  ///
  /// If [isBootGenuine] is false, a false here says nothing more: every system
  /// that the maker did not sign fails. `root` and `emulator` are then left to
  /// the local checks.
  final bool? isDeviceGenuine;

  /// Decides `bootloader` alone: whether the key attestation says that the
  /// bootloader is locked and the system is the maker's.
  final bool? isBootGenuine;

  /// Only for iOS, and only counts while [isAppGenuine] is null. True means that
  /// your server has the key and only cannot judge the app now, so the app goes on
  /// with that key. Apple counts the keys of a device, and many look like fraud.
  final bool? isAppAttestKeySaved;

  /// Decides `unofficialStore`.
  final bool? isFromStore;
}

enum IntegrityProofType {
  /// A Play Integrity token.
  playIntegrity,

  /// An App Attest attestation: the server has to save the key.
  appAttestKey,

  /// An App Attest assertion, signed with a key that the server has.
  appAttestAssertion,
}

/// What your server needs to reach a verdict.
@immutable
class IntegrityProof {
  const IntegrityProof({
    required this.type,
    required this.challenge,
    required this.token,
    this.keyId,
    this.keyAttestation,
  });

  final IntegrityProofType type;

  /// The text that your server gave. The token contains its SHA-256 hash.
  final String challenge;

  /// The Play Integrity token, or the App Attest object as base64.
  final String token;

  /// Only for App Attest.
  final String? keyId;

  /// Only with `androidKeyAttestation`: the certificates of the key attestation
  /// as base64, the one of the key first. Null if the device gave none.
  final List<String>? keyAttestation;

  Map<String, Object?> toJson() => {
    'type': type.name,
    'challenge': challenge,
    'token': token,
    if (keyId != null) 'keyId': keyId,
    if (keyAttestation != null) 'keyAttestation': keyAttestation,
  };
}
