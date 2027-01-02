import 'dart:async';
import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'access_risk.dart';
import 'platform/security_platform.dart';
import 'security_threat.dart';
import 'server_verification.dart';

/// What the server said about one threat. Without a status the device answers, in
/// place of the server if there is a reason.
typedef ServerAnswer = ({ThreatStatus? status, FallbackReason? fallback});

/// Gets a proof from the platform and the verdict on it from the app's server.
class ServerVerifier {
  ServerVerifier(
    this._platform,
    this._settings, {
    Duration maxAge = const Duration(hours: 1),
    this.onAccessRisk,
  }) : _maxAge = maxAge > _settings.reuseFor ? maxAge : _settings.reuseFor;

  final SecurityPlatform _platform;
  final ServerVerification _settings;

  /// Called when [accessRisk] changes: each verdict brings a new one, and a failure
  /// makes it an old one.
  final void Function(AccessRiskReport report)? onAccessRisk;

  /// How long the repeats trust a good verdict.
  final Duration _maxAge;

  /// The request that is running now. Checks that start together share it.
  Future<void>? _running;
  _Answer? _last;
  int _lastNumber = 0;
  bool _hasFailed = false;
  final _sinceLast = Stopwatch();
  DateTime _lastTime = DateTime(0);

  AccessRiskReport _accessRisk = const AccessRiskReport.noAnswer();

  // For all configurations together, because the app has one App Attest key.
  static int _requests = 0;
  static int _lastKeyNumber = 0;

  /// Whether the server answered the newest request with a verdict.
  bool get hasAnswered => !_hasFailed && (_last?.hasVerdict ?? false);

  /// What the newest verdict said about other apps. Not a part of any threat.
  AccessRiskReport get accessRisk => _accessRisk;

  void _setAccessRisk(AccessRiskReport report) {
    if (report == _accessRisk) return;
    _accessRisk = report;
    onAccessRisk?.call(report);
  }

  /// Asks the server now, as [check] does without `canReuse`. If that fails, the
  /// report is an old one or has no answer.
  Future<AccessRiskReport> checkAccessRisk() async {
    await _askOnce();
    return _accessRisk;
  }

  Future<void> _askOnce() =>
      _running ??= _ask().whenComplete(() => _running = null);

  /// Both clocks, because the first one stops while Android sleeps and the user
  /// can change the second one.
  bool _isYoungerThan(Duration limit) {
    final age = DateTime.now().difference(_lastTime);
    return !age.isNegative && age < limit && _sinceLast.elapsed < limit;
  }

  /// Like [check], for the repeats while the app is open. Each request costs
  /// quota, so it only asks the server again when a good verdict gets too old, and
  /// not after a failure.
  Future<ServerAnswer> repeat(SecurityThreat threat) async {
    final answer = _answerTo(threat);
    return !hasAnswered ||
            answer.status?.state != ThreatState.notDetected ||
            _isYoungerThan(_maxAge)
        ? answer
        : check(threat, canReuse: true);
  }

  /// A bad verdict stays until the server takes it back: blocking the network, or
  /// an answer about something else, must not be a way to end it.
  Future<ServerAnswer> check(
    SecurityThreat threat, {
    required bool canReuse,
  }) async {
    if (canReuse && _last != null && _isYoungerThan(_settings.reuseFor)) {
      return _answerTo(threat, hasFailed: false);
    }
    await _askOnce();
    return _answerTo(threat);
  }

  ServerAnswer _answerTo(SecurityThreat threat, {bool? hasFailed}) {
    hasFailed ??= _hasFailed;
    final last = _last;
    final said = last?.about(threat);
    // After a failure only what was bad still counts.
    if (said != null && (!said.isGood || !hasFailed)) {
      return (
        status: ThreatStatus(
          said.isGood ? ThreatState.notDetected : ThreatState.detected,
          source: ThreatSource.server,
          checkedAt: said.time,
        ),
        fallback: null,
      );
    }
    final FallbackReason? reason;
    if (last == null || hasFailed) {
      reason = FallbackReason.unreachable;
    } else if (!last.hasVerdict) {
      reason = FallbackReason.noVerdict;
    } else if (_settings.decides.contains(threat) && !last.leaves(threat)) {
      reason = FallbackReason.notJudged;
    } else {
      reason = null;
    }
    return (status: null, fallback: reason);
  }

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
      await _askOnce();
      return ask();
    }
  }

  static void _requireLong(String challenge) {
    if (utf8.encode(challenge).length < 16) {
      throw ArgumentError('The challenge is shorter than 16 characters');
    }
  }

  Future<void> _ask() async {
    try {
      await _request().timeout(_settings.timeout);
    } catch (error) {
      _hasFailed = true;
      _setAccessRisk(_accessRisk.outdated());
      // Also an Error: a mistake in the app's own code must not stop the checks.
      _report(error);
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

  Future<void> _request() async {
    final number = ++_requests;
    final challenge = await _settings.challenge();
    _requireLong(challenge);
    final askedAt = DateTime.now();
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
    // Also after the timeout, so that the next check can use it.
    if (number > _lastNumber) {
      _lastNumber = number;
      _hasFailed = false;
      _lastTime = DateTime.now();
      _last = _Answer(
        verdict,
        _lastTime,
        provesBootloader: result.provesBootloader,
        before: _last,
      );
      _sinceLast
        ..reset()
        ..start();
      _setAccessRisk(AccessRiskReport.of(verdict, askedAt));
    }
  }
}

typedef _Said = ({bool isGood, DateTime time});

/// The newest verdict, together with what was bad before it and was not taken back.
class _Answer {
  _Answer(
    ServerVerdict verdict,
    DateTime time, {
    required this._provesBootloader,
    _Answer? before,
  }) : hasVerdict =
           verdict.isAppGenuine != null ||
           verdict.isDeviceGenuine != null ||
           verdict.isFromStore != null ||
           verdict.isBootGenuine != null,
       _app = _newest(verdict.isAppGenuine, time, before?._app),
       _store = _newest(verdict.isFromStore, time, before?._store),
       _boot = _newest(verdict.isBootGenuine, time, before?._boot),
       _device = _newest(
         verdict.isDeviceGenuine,
         time,
         // The boot was the reason for it, and that is fine now.
         before?._boot?.isGood == false && verdict.isBootGenuine == true
             ? null
             : before?._device,
       );

  /// Whether the server judged anything. That it has the key is not a verdict.
  final bool hasVerdict;
  final bool _provesBootloader;
  final _Said? _app;
  final _Said? _device;
  final _Said? _store;
  final _Said? _boot;

  static _Said? _newest(bool? isGood, DateTime time, _Said? before) =>
      isGood != null
      ? (isGood: isGood, time: time)
      : before != null && !before.isGood
      ? before
      : null;

  _Said? about(SecurityThreat threat) => leaves(threat)
      ? null
      : switch (threat) {
          SecurityThreat.appIntegrity => _app,
          SecurityThreat.unofficialStore => _store,
          SecurityThreat.bootloader => _boot ?? _device,
          SecurityThreat.root || SecurityThreat.emulator => _device,
          _ => null,
        };

  /// Whether the verdict on the device is there, but says nothing about [threat].
  bool leaves(SecurityThreat threat) => switch (threat) {
    // The start of the device already explains why Google refused it.
    SecurityThreat.root || SecurityThreat.emulator =>
      _boot?.isGood == false && _device?.isGood == false,
    // A good device can still be unlocked if Google did not ask its hardware.
    SecurityThreat.bootloader =>
      _boot == null && !_provesBootloader && _device?.isGood == true,
    _ => false,
  };
}
