import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';

import 'platform/security_platform.dart';
import 'security_threat.dart';
import 'server_verification.dart';

/// Gets a proof from the platform and the verdict on it from the app's server.
class ServerVerifier {
  ServerVerifier(this._platform, this._settings);

  final SecurityPlatform _platform;
  final ServerVerification _settings;

  /// The request that is running now. Checks that start together share it.
  Future<_Answer?>? _running;
  _Answer? _last;
  int _requests = 0;
  int _lastNumber = 0;
  final _sinceLast = Stopwatch();

  /// Null if the server did not answer. The status in it is null if the server
  /// does not know this threat.
  Future<({ThreatStatus? status})?> check(
    SecurityThreat threat, {
    required bool canReuse,
  }) async {
    final last = _last;
    final answer =
        canReuse && last != null && _sinceLast.elapsed < _settings.reuseFor
        ? last
        : await (_running ??= _ask().whenComplete(() => _running = null));
    if (answer == null) return null;
    final isGood = answer.isGood(threat);
    return (
      status: isGood == null
          ? null
          : ThreatStatus(
              isGood ? ThreatState.notDetected : ThreatState.detected,
              source: ThreatSource.server,
            ),
    );
  }

  Future<_Answer?> _ask() async {
    try {
      return await _request().timeout(_settings.timeout);
    } catch (error) {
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
    if (utf8.encode(challenge).length < 16) {
      throw ArgumentError('The challenge is shorter than 16 characters');
    }
    final result = await _platform.requestIntegrityProof(
      challenge,
      androidCloudProjectNumber: _settings.androidCloudProjectNumber,
      androidKeyAttestation: _settings.androidKeyAttestation,
    );
    final verdict = await _settings.verify(result.proof);
    final keyId = result.proof.keyId;
    if (keyId != null) {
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
