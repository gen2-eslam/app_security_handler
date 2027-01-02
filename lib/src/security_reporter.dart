import 'dart:async';
import 'dart:math';

import 'package:flutter/foundation.dart';

import 'security_event.dart';
import 'security_threat.dart';

/// One result to send to your server.
///
/// It has nothing about the user or the device. Add what you need in
/// [SecurityReporter.send], and tell your users about it.
@immutable
class SecurityReport {
  const SecurityReport({
    required this.id,
    required this.time,
    required this.name,
    required this.state,
    this.details = const [],
    this.source = ThreatSource.local,
  });

  /// Random. A report that is sent again keeps it, so your server can drop
  /// repeats.
  final String id;

  /// In UTC, from the device's clock, which can be wrong.
  final DateTime time;

  /// The check, such as `root` or `vpn`.
  final String name;

  final ThreatState state;

  /// Empty unless [SecurityReporter.includeDetails] is set.
  final List<String> details;

  /// Who decided. In the JSON only if it was not the device alone.
  final ThreatSource source;

  Map<String, Object?> toJson() => {
    'id': id,
    'time': time.toIso8601String(),
    'name': name,
    'state': state.name,
    'details': details,
    if (source != ThreatSource.local) 'source': source.name,
  };
}

/// How to send the results of the checks to your server.
class SecurityReporter {
  /// Throws an [ArgumentError] if [maxQueued] or [sendTimeout] is not positive.
  SecurityReporter({
    required this.send,
    this.shouldReport = isDetected,
    this.includeDetails = false,
    this.delay = const Duration(seconds: 2),
    this.retryDelays = const [
      Duration(seconds: 5),
      Duration(seconds: 30),
      Duration(minutes: 2),
    ],
    this.sendTimeout = const Duration(seconds: 30),
    this.maxQueued = 100,
    this.onFailure,
  }) {
    if (maxQueued < 1) {
      throw ArgumentError.value(maxQueued, 'maxQueued', 'must be positive');
    }
    if (sendTimeout <= Duration.zero) {
      throw ArgumentError.value(sendTimeout, 'sendTimeout', 'must be positive');
    }
  }

  /// Sends the reports with your own client, for example a pinned one. If it
  /// throws, the same reports are sent again later.
  final Future<void> Function(List<SecurityReport> reports) send;

  /// Which results to report, by default [isDetected].
  final bool Function(SecurityEvent event) shouldReport;

  /// Whether to add what was found. It can name apps on the user's device, the
  /// address of a proxy or who issued a certificate, which is personal data.
  final bool includeDetails;

  /// How long to collect results before they are sent together.
  final Duration delay;

  /// How long to wait after each failure. After the last one, the reports wait
  /// for the next result.
  final List<Duration> retryDelays;

  /// After this time, [send] counts as failed and the same reports are sent again
  /// later. Your server can then get them twice: see [SecurityReport.id].
  final Duration sendTimeout;

  /// When more reports wait, the oldest are dropped. They are only kept in
  /// memory, so they are lost when the app closes.
  final int maxQueued;

  /// Called each time [send] throws or takes too long.
  final void Function(Object error)? onFailure;

  static bool isDetected(SecurityEvent event) =>
      event.state == ThreatState.detected;
}

/// Sends results until [stop] is called.
class SecurityReporting {
  @internal
  SecurityReporting(Stream<SecurityEvent> events, this._reporter) {
    _subscription = events.listen(
      _add,
      // A check that failed has no result to report.
      onError: (_) {},
    );
  }

  static final _random = Random.secure();

  final SecurityReporter _reporter;
  late final StreamSubscription<SecurityEvent> _subscription;
  final _queue = <SecurityReport>[];
  Timer? _timer;
  bool _isSending = false;
  bool _isStopped = false;
  int _failures = 0;

  /// Stops at once. Reports that were not sent are dropped.
  Future<void> stop() {
    _isStopped = true;
    _timer?.cancel();
    _queue.clear();
    return _subscription.cancel();
  }

  void _add(SecurityEvent event) {
    if (!_reporter.shouldReport(event)) return;
    _queue.add(
      SecurityReport(
        id: [
          for (var i = 0; i < 16; i++)
            _random.nextInt(256).toRadixString(16).padLeft(2, '0'),
        ].join(),
        time: DateTime.now().toUtc(),
        name: event.name,
        state: event.state,
        source: event.threatStatus.source,
        details: _reporter.includeDetails
            ? event.threatStatus.details
            : const [],
      ),
    );
    if (_queue.length > _reporter.maxQueued) _queue.removeAt(0);
    if (!_isSending && !(_timer?.isActive ?? false)) _schedule(_reporter.delay);
  }

  void _schedule(Duration delay) => _timer = Timer(delay, _send);

  Future<void> _send() async {
    final reports = List.of(_queue);
    _isSending = true;
    try {
      await _reporter
          .send(List.unmodifiable(reports))
          .timeout(_reporter.sendTimeout);
      if (_isStopped) return;
      _failures = 0;
      // Some can be gone already, because the queue was full.
      final sent = {for (final report in reports) report.id};
      _queue.removeWhere((report) => sent.contains(report.id));
      if (_queue.isNotEmpty) _schedule(_reporter.delay);
    } catch (error) {
      if (_isStopped) return;
      final delays = _reporter.retryDelays;
      if (_failures < delays.length) {
        _schedule(delays[_failures++]);
      } else {
        _failures = 0;
      }
      _reporter.onFailure?.call(error);
    } finally {
      _isSending = false;
    }
  }
}
