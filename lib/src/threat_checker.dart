import 'dart:async';

import 'package:flutter/foundation.dart';

import 'access_risk.dart';
import 'malware_scan.dart';
import 'platform/security_platform.dart';
import 'security_config.dart';
import 'security_mode.dart';
import 'security_threat.dart';
import 'server_verification.dart';
import 'server_verifier.dart';
import 'status_monitor.dart';

/// Runs the native checks, and adds the parts that only Dart can answer.
class ThreatChecker {
  ThreatChecker(this._platform);

  /// The Android side uses the same limit.
  static const _allowedOffset = Duration(minutes: 5);

  /// Far longer than any check needs. An answer that never comes would stop the
  /// repeats, and keep the app waiting.
  static const _timeout = Duration(seconds: 30);

  final SecurityPlatform _platform;
  final _monitors = <SecurityThreat, StatusMonitor<ThreatStatus>>{};
  SecurityConfig _config = SecurityConfig();
  ServerVerifier? _server;
  final _warned = <SecurityThreat>{};
  final _accessRisks = StreamController<AccessRiskReport>.broadcast();

  set config(SecurityConfig config) {
    final settings = config.serverVerification;
    // The same object keeps what the server said, so a bad verdict stays.
    if (_server == null || !identical(settings, _config.serverVerification)) {
      _server = settings != null && settings.isOnThisPlatform
          ? _verifier(settings)
          : null;
    }
    _config = config;
    _warned.clear();
    // Checks that are running have used the old values.
    for (final monitor in _monitors.values) {
      monitor.refresh(isOutdated: true);
    }
  }

  ServerVerifier _verifier(ServerVerification settings) {
    late final ServerVerifier server;
    return server = ServerVerifier(
      _platform,
      settings,
      onAccessRisk: (report) {
        // A late answer can belong to an old configuration.
        if (identical(server, _server)) _accessRisks.add(report);
      },
    );
  }

  /// What the newest verdict of the server said about other apps.
  AccessRiskReport get accessRisk =>
      _server?.accessRisk ?? const AccessRiskReport.noAnswer();

  /// Every change of [accessRisk] that a request to the server causes. Listening
  /// does not ask the server.
  Stream<AccessRiskReport> get onAccessRisk => _accessRisks.stream;

  /// Asks the server now, for a sensitive action. Without a server there is no
  /// answer.
  Future<AccessRiskReport> checkAccessRisk() async =>
      await _server?.checkAccessRisk() ?? const AccessRiskReport.noAnswer();

  /// Runs the checks that someone listens to again.
  void recheck() {
    for (final monitor in _monitors.values) {
      monitor.refresh();
    }
  }

  SecurityMode get mode => _config.mode;

  /// Whether the app named the checks itself.
  bool get hasOwnChoice => _config.threats != null;

  /// Also true if it is only set up for the other platform.
  bool get hasServer => _config.serverVerification != null;

  MalwareRules? get malwareRules => _config.malwareRules;

  /// The checks to run when the app does not ask for a certain one.
  Set<SecurityThreat> get enabled => _config.threats ?? SecurityThreat.standard;

  /// For a repeat: uses the verdict that is there, or checks locally if the server
  /// gave none. See [ServerVerifier.repeat].
  Future<ThreatStatus> _repeat(SecurityThreat threat) async {
    final server = _server;
    if (server == null || !threat.byServer) return _checkLocally(threat);
    return _orLocally(threat, await server.repeat(threat));
  }

  Future<ThreatStatus> _orLocally(
    SecurityThreat threat,
    ServerAnswer answer,
  ) async =>
      answer.status ?? await _checkLocally(threat, fallback: answer.fallback);

  /// A proof for the app's server that is bound to [request].
  Future<IntegrityProof> proveRequest(
    String request, {
    required String challenge,
  }) {
    final server = _server;
    if (server == null) {
      throw StateError(
        'proveRequest needs SecurityConfig.serverVerification for this platform',
      );
    }
    return server.prove(request, challenge);
  }

  /// Tells the developer, once, about a check that cannot find anything because
  /// its values were not given to `configure`. Silent in release builds.
  void warnIfNotConfigured(SecurityThreat threat) {
    if (!kDebugMode || (_server != null && threat.byServer)) return;
    final missing = _config.missingFor(threat);
    if (missing == null || !_warned.add(threat)) return;
    debugPrint(
      'app_security_handler: ${threat.name} cannot find anything and never '
      'locks. Call configure() with $missing.',
    );
  }

  /// With [canReuse], a recent verdict of the server is good enough.
  Future<ThreatStatus> check(
    SecurityThreat threat, {
    bool canReuse = false,
  }) async {
    final server = _server;
    if (server == null || !threat.byServer) {
      return _checkLocally(threat);
    }
    return _orLocally(threat, await server.check(threat, canReuse: canReuse));
  }

  Future<ThreatStatus> _checkLocally(
    SecurityThreat threat, {
    FallbackReason? fallback,
  }) async {
    final local = await limited(_askLocally(threat));
    return ThreatStatus(
      local.state,
      details: local.details,
      source: fallback == null ? ThreatSource.local : ThreatSource.fallback,
      fallbackReason: fallback,
      checkedAt: DateTime.now(),
    );
  }

  /// The answer of a check, or `unknown` if it does not come.
  static Future<ThreatStatus> limited(Future<ThreatStatus> check) =>
      check.timeout(
        _timeout,
        onTimeout: () =>
            const ThreatStatus(ThreatState.unknown, details: ['timeout']),
      );

  Future<ThreatStatus> _askLocally(SecurityThreat threat) async {
    warnIfNotConfigured(threat);
    if (threat == SecurityThreat.timeSpoofing) {
      final trustedTime = _config.trustedTime;
      if (trustedTime != null) return _compareTime(trustedTime);
    }
    final native = await _platform.checkThreat(threat, _config);
    return threat == SecurityThreat.obfuscationIssues
        ? withDartObfuscation(native, isObfuscated: _isDartObfuscated)
        : native;
  }

  StatusMonitor<ThreatStatus> monitor(SecurityThreat threat) =>
      _monitors.putIfAbsent(
        threat,
        () => StatusMonitor(
          check: () => check(threat, canReuse: true),
          // The measured offset differs a little each time.
          isSame: threat == SecurityThreat.timeSpoofing
              ? (a, b) => a.state == b.state
              : null,
          interval: () => threat.repeats ? _config.recheckInterval : null,
          repeat: () => _repeat(threat),
        ),
      );

  static Future<ThreatStatus> _compareTime(
    Future<DateTime> Function() trustedTime,
  ) async {
    final DateTime expected;
    final watch = Stopwatch()..start();
    try {
      expected = await trustedTime();
    } catch (_) {
      // For example, the device is offline.
      return const ThreatStatus(
        ThreatState.unknown,
        details: ['trustedTimeFailed'],
      );
    }
    final offset = DateTime.now().difference(expected);
    // The answer can be as old as the request took.
    if (offset.abs() <= _allowedOffset + watch.elapsed) {
      return const ThreatStatus(ThreatState.notDetected);
    }
    return ThreatStatus(
      ThreatState.detected,
      details: ['offsetSeconds:${offset.inSeconds}'],
    );
  }

  static bool get _isDartObfuscated =>
      '${_ObfuscationProbe().runtimeType}' !=
      '_Obfuscation'
          'Probe';

  /// Adds the Dart answer to the [native] one. iOS has no native check, so there
  /// the Dart answer decides.
  static ThreatStatus withDartObfuscation(
    ThreatStatus native, {
    required bool isObfuscated,
  }) {
    if (!isObfuscated) {
      return ThreatStatus(
        ThreatState.detected,
        details: [
          'dart',
          if (native.state == ThreatState.detected) ...native.details,
        ],
      );
    }
    return native.details.contains('notSupported')
        ? const ThreatStatus(ThreatState.notDetected)
        : native;
  }
}

class _ObfuscationProbe {}
