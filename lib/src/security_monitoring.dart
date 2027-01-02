import 'dart:async';

import 'package:flutter/foundation.dart';

import 'access_risk.dart';
import 'malware_scan.dart';
import 'request_decision.dart';
import 'security_callbacks.dart';
import 'security_event.dart';
import 'security_threat.dart';

/// How far the monitoring for [SecurityCallbacks] is. It says nothing about what
/// the checks found.
enum SecurityPhase {
  /// Not started, or stopped.
  stopped,

  /// Started, and some checks have no first result yet.
  checking,

  /// Every check had its first result or its time was over.
  monitoring,
}

/// What `initialize` gives back. Monitoring runs then, but the first checks are
/// usually not done: wait for [initialChecks] for that.
@immutable
class SecurityInitialization {
  @internal
  SecurityInitialization({
    required this.initialChecks,
    required List<String> problems,
  }) : problems = List.unmodifiable(problems);

  /// The first results. It never fails, and completes at once with
  /// [SecuritySummary.wasStopped] if monitoring ends before.
  final Future<SecuritySummary> initialChecks;

  /// Mistakes in the configuration, in words for developers. They stop nothing.
  final List<String> problems;
}

/// One run of the monitoring, from start to stop. It has no checks of its own: it
/// listens to the same monitors as every stream, and keeps what changed.
class SecurityMonitoring {
  SecurityMonitoring({
    required this._eventsOf,
    required this._threats,
    required this._callbacks,
    required this._scan,
    required this._rejected,
    required this._risks,
    required this._risk,
    required this._onDone,
  });

  /// Longer than the server's default timeout and a local check after it.
  static const _limit = Duration(seconds: 60);

  final Stream<SecurityEvent> Function(SecurityThreat threat) _eventsOf;

  /// What to follow now. It can change with the configuration and the callbacks.
  final Set<SecurityThreat> Function() _threats;
  final Future<MalwareScan>? Function() _scan;
  final Stream<RequestDecision> _rejected;
  final Stream<AccessRiskReport> _risks;
  final AccessRiskReport Function() _risk;
  final void Function() _onDone;
  SecurityCallbacks? _callbacks;

  final _subscriptions = <SecurityThreat, StreamSubscription<SecurityEvent>>{};
  final _results = <SecurityThreat, SecurityUpdate>{};

  /// The threats that were found and not resolved, also while they are unknown.
  final _found = <SecurityThreat>{};
  final _failed = <SecurityThreat>{};
  final _first = Completer<SecuritySummary>();
  StreamSubscription<RequestDecision>? _requests;
  StreamSubscription<AccessRiskReport>? _riskReports;

  /// The risks that are still there and that a callback knows of.
  final _toldRisks = <AccessRiskKind>{};
  MalwareScan? _malware;
  bool _isScanning = false;
  bool _isActive = true;
  Timer? _timeout;

  Future<SecuritySummary> get initialChecks => _first.future;

  bool get isDone => _first.isCompleted;

  void start() {
    follow();
    _followRequests();
    _riskReports = _risks.listen(_addRisk);
    // The stream only has changes, and the server can have answered before.
    scheduleMicrotask(() {
      if (_isActive) _addRisk(_risk());
    });
    _timeout = Timer(_limit, _finish);
    final scan = _scan();
    if (scan != null) {
      _isScanning = true;
      unawaited(_waitFor(scan));
    }
    _finishIfDone();
  }

  /// Replaces the callbacks. New ones first get every result that is there.
  void attach(SecurityCallbacks? callbacks) {
    _callbacks = callbacks;
    follow();
    _followRequests();
    _toldRisks.clear();
    if (callbacks == null) return;
    // Not before the caller goes on, like a stream.
    scheduleMicrotask(() {
      bool isCurrent() => _isActive && identical(_callbacks, callbacks);
      for (final threat in _results.keys.toList()) {
        if (!isCurrent()) return;
        final last = _results[threat]!;
        // An old screenshot is no news.
        if (threat == SecurityThreat.screenshot && !last.isUnsupported) {
          continue;
        }
        final change = switch (last.state) {
          ThreatState.detected => SecurityChange.detected,
          ThreatState.notDetected => SecurityChange.clear,
          ThreatState.unknown => last.change,
        };
        _dispatch(_updateOf(last.event, threat, change, last.time));
      }
      if (isCurrent()) _addRisk(_risk());
      final malware = _malware;
      if (isCurrent() && malware != null) _reportMalware(malware);
      if (isCurrent() && isDone) {
        _run(callbacks.onInitialChecksCompleted, _summary());
      }
    });
  }

  /// Starts and stops checks, so that exactly [_threats] are followed.
  void follow() {
    final threats = _threats();
    _subscriptions.removeWhere((threat, subscription) {
      if (threats.contains(threat)) return false;
      unawaited(subscription.cancel());
      _results.remove(threat);
      _found.remove(threat);
      _failed.remove(threat);
      return true;
    });
    for (final threat in threats) {
      _subscriptions[threat] ??= _eventsOf(threat).listen(
        (event) => _add(threat, event),
        onError: (Object error, StackTrace stackTrace) =>
            _fail(threat, error, stackTrace),
      );
    }
    if (_timeout != null) _finishIfDone();
  }

  /// Requests are news of their own: they have no first result to wait for.
  void _followRequests() {
    if (_callbacks?.hasRequestCallback ?? false) {
      _requests ??= _rejected.listen(
        (decision) =>
            _run(_callbacks?.requestCallback(decision.kind), decision),
        onError: (Object error, StackTrace stackTrace) {
          if (_isActive) _reportError(SecurityError(error, stackTrace));
        },
      );
    } else {
      unawaited(_requests?.cancel());
      _requests = null;
    }
  }

  void _addRisk(AccessRiskReport report) {
    // An old report is no news, and does not say that the risk is gone.
    if (!report.isCurrent) return;
    for (final kind in AccessRiskKind.values) {
      final callback = _callbacks?.riskCallback(kind);
      if (!kind.isIn(report)) {
        _toldRisks.remove(kind);
      } else if (callback != null && _toldRisks.add(kind)) {
        _run(callback, report);
      }
    }
  }

  /// Ends at once: no callback is called after it.
  Future<void> stop() async {
    _isActive = false;
    _timeout?.cancel();
    if (!isDone) _first.complete(_summary(wasStopped: true));
    final subscriptions = _subscriptions.values.toList();
    _subscriptions.clear();
    await Future.wait([
      for (final each in subscriptions) each.cancel(),
      ?_requests?.cancel(),
      ?_riskReports?.cancel(),
    ]);
  }

  void _add(SecurityThreat threat, SecurityEvent event) {
    if (!_isActive) return;
    final status = event.threatStatus;
    final SecurityChange change;
    switch (status.state) {
      case ThreatState.detected:
        final isNew = _found.add(threat);
        change = isNew || threat == SecurityThreat.screenshot
            ? SecurityChange.detected
            : SecurityChange.updated;
      case ThreatState.notDetected:
        change = _found.remove(threat)
            ? SecurityChange.resolved
            : _results[threat]?.state == ThreatState.notDetected
            ? SecurityChange.updated
            : SecurityChange.clear;
      case ThreatState.unknown:
        change = isUnsupported(threat, status)
            ? SecurityChange.unsupported
            : SecurityChange.unknown;
    }
    final update = _updateOf(
      event,
      threat,
      change,
      status.checkedAt ?? DateTime.now(),
    );
    _results[threat] = update;
    _failed.remove(threat);
    _dispatch(update);
    _finishIfDone();
  }

  /// With the type of the event, so that a callback for it can take it.
  static SecurityUpdate _updateOf(
    SecurityEvent event,
    SecurityThreat threat,
    SecurityChange change,
    DateTime time,
  ) {
    // The types are written out, because Dart would take SecurityEvent for all.
    SecurityUpdate<E> typed<E extends SecurityEvent>(E event) => SecurityUpdate(
      threat: threat,
      event: event,
      change: change,
      time: time,
    );
    return switch (event) {
      ThreatEvent() => typed<ThreatEvent>(event),
      VpnEvent() => typed<VpnEvent>(event),
      PasscodeEvent() => typed<PasscodeEvent>(event),
      DevModeEvent() => typed<DevModeEvent>(event),
      ScreenshotTakenEvent() => typed<ScreenshotTakenEvent>(event),
      ScreenRecordingEvent() => typed<ScreenRecordingEvent>(event),
      OngoingCallEvent() => typed<OngoingCallEvent>(event),
    };
  }

  void _fail(SecurityThreat threat, Object error, StackTrace stackTrace) {
    if (!_isActive) return;
    _failed.add(threat);
    _reportError(SecurityError(error, stackTrace, threat: threat));
    _finishIfDone();
  }

  Future<void> _waitFor(Future<MalwareScan> scan) async {
    try {
      final result = await scan;
      if (!_isActive) return;
      _malware = result;
      _reportMalware(result);
    } catch (error, stackTrace) {
      if (_isActive) _reportError(SecurityError(error, stackTrace));
    } finally {
      _isScanning = false;
      _finishIfDone();
    }
  }

  void _reportMalware(MalwareScan scan) {
    if (scan.apps.isNotEmpty) _run(_callbacks?.onMalwareDetected, scan);
  }

  void _finishIfDone() {
    if (isDone || _isScanning) return;
    final isWaiting = _subscriptions.keys.any(
      (threat) =>
          !threat.onlyEvents &&
          !_results.containsKey(threat) &&
          !_failed.contains(threat),
    );
    if (!isWaiting) _finish();
  }

  void _finish() {
    if (!_isActive || isDone) return;
    _timeout?.cancel();
    final summary = _summary();
    _first.complete(summary);
    _onDone();
    _run(_callbacks?.onInitialChecksCompleted, summary);
  }

  SecuritySummary _summary({bool wasStopped = false}) => SecuritySummary(
    results: _results,
    unanswered: {
      for (final threat in _subscriptions.keys)
        if (_failed.contains(threat) ||
            !threat.onlyEvents && !_results.containsKey(threat))
          threat,
    },
    wasStopped: wasStopped,
    malware: _malware,
  );

  void _dispatch(SecurityUpdate update) {
    final calls = _callbacks?.callsFor(update).toList() ?? const [];
    for (final call in calls) {
      // A callback can stop the monitoring.
      if (!_isActive) return;
      _guard(call, update.threat);
    }
  }

  void _run<T>(SecurityCallback<T>? callback, T value) {
    if (callback != null && _isActive) _guard(() => callback(value), null);
  }

  void _guard(FutureOr<void> Function() call, SecurityThreat? threat) {
    void fail(Object error, StackTrace stackTrace) => _reportError(
      SecurityError(error, stackTrace, threat: threat, isFromCallback: true),
    );
    try {
      final result = call();
      // Not catchError, which fails for a Future of something else, such as bool.
      if (result is Future<void>) {
        unawaited(result.then((_) {}, onError: fail));
      }
    } catch (error, stackTrace) {
      fail(error, stackTrace);
    }
  }

  void _reportError(SecurityError error) {
    final onError = _callbacks?.onError;
    void uncaught(Object error, StackTrace stackTrace) =>
        Zone.current.handleUncaughtError(error, stackTrace);
    if (onError == null) {
      if (error.isFromCallback) {
        uncaught(error.error, error.stackTrace);
      } else if (kDebugMode) {
        debugPrint('app_security_handler: a check failed: $error');
      }
      return;
    }
    try {
      final result = onError(error);
      if (result is Future<void>) {
        unawaited(result.then((_) {}, onError: uncaught));
      }
    } catch (error, stackTrace) {
      uncaught(error, stackTrace);
    }
  }
}
