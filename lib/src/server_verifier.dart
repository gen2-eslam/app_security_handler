import 'dart:async';
import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'platform/security_platform.dart';
import 'security_threat.dart';
import 'server_verification.dart';

/// Gets a proof from the platform and the verdict on it from the app's server.
class ServerVerifier {
  ServerVerifier(
    this._platform,
    this._settings, {
    Duration maxAge = const Duration(hours: 1),
  }) : _maxAge = maxAge > _settings.reuseFor ? maxAge : _settings.reuseFor;

  final SecurityPlatform _platform;
  final ServerVerification _settings;

  /// How long the repeats trust a good verdict.
  final Duration _maxAge;

  /// The request that is running now. Checks that start together share it.
  Future<_Answer?>? _running;
  _Answer? _last;

  /// The newest answer with a verdict, also if the server failed after it.
  _Answer? _lastVerdict;
  int _lastNumber = 0;
  bool _hasFailed = false;
  final _sinceLast = Stopwatch();
  DateTime _lastTime = DateTime(0);

  // For all configurations together, because the app has one App Attest key.
  static int _requests = 0;
  static int _lastKeyNumber = 0;

  /// Whether the server answered the newest request with a verdict.
  bool get hasAnswered => !_hasFailed && (_last?.hasVerdict ?? false);

  /// Both clocks, because the first one stops while Android sleeps and the user
  /// can change the second one.
  bool _isYoungerThan(Duration limit) {
    final age = DateTime.now().difference(_lastTime);
    return !age.isNegative && age < limit && _sinceLast.elapsed < limit;
  }

  /// Like [check], for the repeats while the app is open. Each request costs
  /// quota, so it only asks the server again when a good verdict gets too old, and
  /// not after a failure.
  Future<({ThreatStatus? status})?> repeat(SecurityThreat threat) async {
    if (!hasAnswered) return _badVerdict(threat);
    final status = _statusOf(_last!, threat);
    return status?.state != ThreatState.notDetected || _isYoungerThan(_maxAge)
        ? (status: status)
        : check(threat, canReuse: true);
  }

  /// Null if the server did not answer, or gave no verdict at all. The status in
  /// it is null if the server does not know this threat.
  ///
  /// A bad verdict stays until the server gives another one: blocking the network
  /// must not be a way to end it.
  Future<({ThreatStatus? status})?> check(
    SecurityThreat threat, {
    required bool canReuse,
  }) async {
    final last = _last;
    final answer =
        canReuse && last != null && _isYoungerThan(_settings.reuseFor)
        ? last
        : await (_running ??= _ask().whenComplete(() => _running = null));
    return answer == null || !answer.hasVerdict
        ? _badVerdict(threat)
        : (status: _statusOf(answer, threat));
  }

  /// Null if the last verdict was not bad for [threat].
  ({ThreatStatus? status})? _badVerdict(SecurityThreat threat) {
    final last = _lastVerdict;
    final status = last == null ? null : _statusOf(last, threat);
    return status?.state == ThreatState.detected ? (status: status) : null;
  }

  static ThreatStatus? _statusOf(_Answer answer, SecurityThreat threat) =>
      switch (answer.isGood(threat)) {
        null => null,
        final isGood => ThreatStatus(
          isGood ? ThreatState.notDetected : ThreatState.detected,
          source: ThreatSource.server,
        ),
      };

  /// A proof for the app's server that is bound to [request]. It is never used
  /// twice, and nothing takes its place if it fails.
  Future<IntegrityProof> prove(String request, String challenge) =>
      _prove(request, challenge).timeout(_settings.timeout);

  Future<IntegrityProof> _prove(String request, String challenge) async {
    _requireLong(challenge);
    final hash = base64Url.encode(sha256.convert(utf8.encode(request)).bytes);
    Future<IntegrityProof> ask() async {
      final result = await _platform.requestIntegrityProof(
        '$challenge.$hash',
        androidCloudProjectNumber: _settings.androidCloudProjectNumber,
        androidKeyAttestation: false,
        needsSavedKey: true,
      );
      return IntegrityProof(
        type: result.proof.type,
        challenge: challenge,
        token: result.proof.token,
        keyId: result.proof.keyId,
      );
    }

    try {
      return await ask();
    } on PlatformException catch (error) {
      if (error.code != 'appAttestNoKey') rethrow;
      // The server has no key of this app yet, so register one first.
      await (_running ??= _ask().whenComplete(() => _running = null));
      return ask();
    }
  }

  static void _requireLong(String challenge) {
    if (utf8.encode(challenge).length < 16) {
      throw ArgumentError('The challenge is shorter than 16 characters');
    }
  }

  Future<_Answer?> _ask() async {
    try {
      return await _request().timeout(_settings.timeout);
    } catch (error) {
      _hasFailed = true;
      // Also an Error: a mistake in the app's own code must not stop the checks.
      _report(error);
      return null;
    }
  }

  void _report(Object error) {
    // Not in release builds, because the error can contain the app's data.
    if (kDebugMode) {
      debugPrint('app_security_handler: no verdict from the server: $error');
    }
    try {
      _settings.onFailure?.call(error);
    } catch (error, stackTrace) {
      Zone.current.handleUncaughtError(error, stackTrace);
    }
  }

  Future<_Answer> _request() async {
    final number = ++_requests;
    final challenge = await _settings.challenge();
    _requireLong(challenge);
    final result = await _platform.requestIntegrityProof(
      challenge,
      androidCloudProjectNumber: _settings.androidCloudProjectNumber,
      androidKeyAttestation: _settings.androidKeyAttestation,
    );
    final verdict = await _settings.verify(result.proof);
    final keyId = result.proof.keyId;
    // A late answer must not undo what a newer one said about the key.
    if (keyId != null && number > _lastKeyNumber) {
      _lastKeyNumber = number;
      await _platform.setAppAttestKeyAccepted(
        keyId,
        accepted: verdict.isAppGenuine ?? verdict.isAppAttestKeySaved ?? false,
      );
    }
    final answer = _Answer(verdict, provesBootloader: result.provesBootloader);
    // Also after the timeout, so that the next check can use it.
    if (number > _lastNumber) {
      _lastNumber = number;
      _last = answer;
      if (answer.hasVerdict) _lastVerdict = answer;
      _hasFailed = false;
      _lastTime = DateTime.now();
      _sinceLast
        ..reset()
        ..start();
    }
    return answer;
  }
}

class _Answer {
  _Answer(this._verdict, {required this._provesBootloader});

  final ServerVerdict _verdict;
  final bool _provesBootloader;

  /// Whether the server judged anything. That it has the key is not a verdict.
  bool get hasVerdict =>
      _verdict.isAppGenuine != null ||
      _verdict.isDeviceGenuine != null ||
      _verdict.isFromStore != null ||
      _verdict.isBootGenuine != null;

  bool? isGood(SecurityThreat threat) => switch (threat) {
    SecurityThreat.appIntegrity => _verdict.isAppGenuine,
    SecurityThreat.unofficialStore => _verdict.isFromStore,
    SecurityThreat.bootloader when _verdict.isBootGenuine != null =>
      _verdict.isBootGenuine,
    // The start of the device already explains why Google refused it.
    SecurityThreat.root || SecurityThreat.emulator
        when _verdict.isBootGenuine == false &&
            _verdict.isDeviceGenuine == false =>
      null,
    // A good device can still be unlocked if Google did not ask its hardware.
    SecurityThreat.bootloader
        when !_provesBootloader && _verdict.isDeviceGenuine == true =>
      null,
    SecurityThreat.root ||
    SecurityThreat.bootloader ||
    SecurityThreat.emulator => _verdict.isDeviceGenuine,
    _ => null,
  };
}
