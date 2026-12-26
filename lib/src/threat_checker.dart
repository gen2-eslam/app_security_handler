import 'platform/security_platform.dart';
import 'security_config.dart';
import 'security_threat.dart';
import 'server_verifier.dart';
import 'status_monitor.dart';

/// Runs the native checks, and adds the parts that only Dart can answer.
class ThreatChecker {
  ThreatChecker(this._platform);

  /// The Android side uses the same limit.
  static const _allowedOffset = Duration(minutes: 5);

  final SecurityPlatform _platform;
  final _monitors = <SecurityThreat, StatusMonitor<ThreatStatus>>{};
  SecurityConfig _config = SecurityConfig();
  ServerVerifier? _server;

  set config(SecurityConfig config) {
    _config = config;
    final settings = config.serverVerification;
    _server = settings != null && settings.isOnThisPlatform
        ? ServerVerifier(_platform, settings)
        : null;
  }

  /// With [canReuse], a recent verdict of the server is good enough.
  Future<ThreatStatus> check(
    SecurityThreat threat, {
    bool canReuse = false,
  }) async {
    final server = _server;
    if (server == null || !ServerVerifier.threats.contains(threat)) {
      return _checkLocally(threat);
    }
    final answer = await server.check(threat, canReuse: canReuse);
    if (answer != null) return answer.status ?? await _checkLocally(threat);
    final local = await _checkLocally(threat);
    return ThreatStatus(
      local.state,
      details: local.details,
      source: ThreatSource.fallback,
    );
  }

  Future<ThreatStatus> _checkLocally(SecurityThreat threat) async {
    if (threat == SecurityThreat.timeSpoofing) {
      final trustedTime = _config.trustedTime;
      if (trustedTime != null) return _compareTime(trustedTime);
    }
    final native = await _platform.checkThreat(threat, _config);
    return threat == SecurityThreat.obfuscationIssues
        ? withDartObfuscation(native, isObfuscated: _isDartObfuscated)
        : native;
  }

  Stream<ThreatStatus> watch(SecurityThreat threat) => _monitors
      .putIfAbsent(
        threat,
        () => StatusMonitor(
          check: () => check(threat, canReuse: true),
          // The measured offset differs a little each time.
          isSame: threat == SecurityThreat.timeSpoofing
              ? (a, b) => a.state == b.state
              : null,
        ),
      )
      .stream;

  Future<Map<SecurityThreat, ThreatStatus>> checkAll() async {
    final results = await Future.wait(
      SecurityThreat.values.map((threat) => check(threat, canReuse: true)),
    );
    return Map.fromIterables(SecurityThreat.values, results);
  }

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

  /// Adds the Dart answer to the [native] one. iOS has no native answer, so
  /// there the Dart one decides.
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
    return native.state == ThreatState.unknown
        ? const ThreatStatus(ThreatState.notDetected)
        : native;
  }
}

class _ObfuscationProbe {}
