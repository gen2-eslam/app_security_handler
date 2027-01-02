import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';

import 'app_security_handler.dart';
import 'security_mode.dart';
import 'security_threat.dart';

/// Shows another screen instead of the app while one of [lockOn] is detected.
///
/// Optional: nothing is locked without this widget. Put it around the whole app,
/// so that it covers every page:
///
/// ```dart
/// MaterialApp(
///   builder: (context, child) => SecurityGate(
///     lockOn: const {SecurityThreat.root, SecurityThreat.hooks},
///     lockedBuilder: (context, threats) => const BlockedPage(),
///     child: child!,
///   ),
/// )
/// ```
///
/// A check can be wrong about an honest user, so choose few threats, and give
/// the user a way to contact you. Someone who controls the device can remove the
/// gate: your server must not rely on it.
class SecurityGate extends StatefulWidget {
  const SecurityGate({
    required this.lockOn,
    required this.lockedBuilder,
    required this.child,
    this.onLocked,
    this.verification,
    @visibleForTesting this.security,
    super.key,
  });

  /// In [SecurityMode.testing] the gate never locks.
  ///
  /// [SecurityThreat.screenshot] is ignored: it never ends, so the app would stay
  /// locked. In debug builds, the console tells you about that, and about a threat
  /// that needs values from `configure`.
  final Set<SecurityThreat> lockOn;

  /// Builds the screen to show, with the threats that were detected.
  final Widget Function(BuildContext context, Set<SecurityThreat> threats)
  lockedBuilder;

  /// The app. It keeps its state while it is hidden. Without [verification] it is
  /// visible until the first checks finish.
  final Widget child;

  /// Called when the app becomes locked, for example to sign the user out.
  final void Function(Set<SecurityThreat> threats)? onLocked;

  /// Shows another screen until the first checks finish. Null shows the app at
  /// once.
  final GateVerification? verification;

  final AppSecurityHandler? security;

  @override
  State<SecurityGate> createState() => _SecurityGateState();
}

/// What a [SecurityGate] shows before the first checks finish.
///
/// The app is only built after that, so its pages and its navigator do not exist
/// meanwhile. It happens once, unless you set [continuous]: later checks run behind
/// the app.
@immutable
class GateVerification {
  const GateVerification({
    required this.builder,
    this.timeout = const Duration(seconds: 10),
    this.required = const {},
    this.continuous,
  });

  final Widget Function(BuildContext context, GateProgress progress) builder;

  /// The app opens after this time without the answers that are missing, unless
  /// they are [required]. A threat that is found later still locks it. With
  /// `ServerVerification`, use more than its own timeout.
  final Duration timeout;

  /// The threats of [SecurityGate.lockOn] that need a clear answer. The app stays
  /// closed while one is unknown, so an honest user whose device cannot answer
  /// does not get in. Use it only where that is better than an open app.
  ///
  /// With `ServerVerification`, an answer of the device in place of your server
  /// ([ThreatSource.fallback]) is not a clear one. Someone could block the network
  /// for it, but an honest user without a network does not get in either.
  ///
  /// A check that the platform does not have is left out.
  final Set<SecurityThreat> required;

  /// Keeps asking for the [required] answers while the app is open. Null, the
  /// default, only asks for them before it opens.
  final ContinuousVerification? continuous;
}

/// What happens to an open app when a required answer is lost.
enum GateFailure {
  /// The app stays open, and [ContinuousVerification.onLost] tells you.
  stayOpen,

  /// The screen of [GateVerification.builder] covers the app until the answer is
  /// back. The app keeps its state.
  close,
}

/// Verification that goes on after the app has opened, for the threats in
/// [GateVerification.required].
///
/// An answer counts for [maxAge]. Then the check runs again, and asks your server
/// if it decides. An answer is lost when it is not clear, or not renewed, for
/// [grace]. A threat that is found locks at once, as without this.
///
/// Honest users lose their network too, so give them enough [grace]. And it does
/// not replace your server: it only decides what this app shows.
@immutable
class ContinuousVerification {
  const ContinuousVerification({
    required this.whenLost,
    this.maxAge = const Duration(minutes: 15),
    this.grace = const Duration(minutes: 1),
    this.retryEvery = const Duration(seconds: 30),
    this.onLost,
    this.onRestored,
  });

  final GateFailure whenLost;

  /// With `ServerVerification`, each time costs a request of your quota. If the app
  /// was away for longer, it is verified again before it is shown.
  final Duration maxAge;

  /// How long an answer can be missing before it is lost.
  final Duration grace;

  /// How often to ask again while an answer is missing. The screen has a button for
  /// it too, with [GateProgress.retry].
  final Duration retryEvery;

  /// Called with the threats that have no answer now.
  final void Function(Set<SecurityThreat> threats)? onLost;

  /// Called when every required answer is back.
  final VoidCallback? onRestored;
}

/// How far a [GateVerification] is.
@immutable
class GateProgress {
  @internal
  const GateProgress({this.unavailable = const {}, this.retry});

  /// The required threats without an answer. Empty while the checks run.
  final Set<SecurityThreat> unavailable;

  /// Runs the checks of [unavailable] again. Null while the checks run.
  final VoidCallback? retry;
}

class _SecurityGateState extends State<SecurityGate> {
  final _subscriptions = <SecurityThreat, StreamSubscription<ThreatStatus>>{};
  final _detected = <SecurityThreat>{};

  /// The threats with an answer, and whether it is a clear one.
  final _answers = <SecurityThreat, bool>{};

  /// Once it is open, only a detected threat hides the app again.
  late bool _isOpen = widget.verification == null;

  /// Null when the time is over.
  Timer? _timeout;
  int _attempt = 0;
  late final AppSecurityHandler _security =
      widget.security ?? AppSecurityHandler.instance;
  late final StreamSubscription<void> _configured;

  // Only for ContinuousVerification, once the app is open.
  /// Runs until the answer is too old.
  final _ages = <SecurityThreat, Timer>{};

  /// Runs until a missing answer is lost.
  final _graces = <SecurityThreat, Timer>{};
  final _lost = <SecurityThreat>{};
  Timer? _retryTimer;
  final _asking = <SecurityThreat>{};

  /// Grows with each configuration, so that an answer for an old one is dropped.
  int _generation = 0;
  DateTime? _leftAt;
  late final AppLifecycleListener _lifecycle;

  ContinuousVerification? get _continuous =>
      _isOpen ? widget.verification?.continuous : null;

  @override
  void initState() {
    super.initState();
    _lifecycle = AppLifecycleListener(
      onHide: () => _leftAt = DateTime.now(),
      onResume: _return,
    );
    _subscribe();
    if (!_isOpen) _startTimeout();
    _openIfDone();
    _configured = _security.onConfigured.listen(
      (_) => setState(() {
        _subscribe();
        _openIfDone();
        // What the old values said does not count any more.
        _asking.clear();
        _generation++;
        if (_continuous != null) _requiredNow.forEach(_miss);
      }),
    );
  }

  @override
  void didUpdateWidget(SecurityGate oldWidget) {
    super.didUpdateWidget(oldWidget);
    _subscribe();
    _openIfDone();
    _follow();
  }

  @override
  void dispose() {
    _timeout?.cancel();
    _retryTimer?.cancel();
    for (final timer in [..._ages.values, ..._graces.values]) {
      timer.cancel();
    }
    _lifecycle.dispose();
    _configured.cancel();
    for (final subscription in _subscriptions.values) {
      subscription.cancel();
    }
    super.dispose();
  }

  /// The required threats that are still unknown.
  Set<SecurityThreat> _unavailable(GateVerification verification) => {
    for (final threat in _subscriptions.keys)
      if (!threat.onlyEvents &&
          verification.required.contains(threat) &&
          _answers[threat] != true)
        threat,
  };

  void _startTimeout() {
    _timeout?.cancel();
    _timeout = Timer(
      widget.verification!.timeout,
      () => setState(() {
        _timeout = null;
        _openIfDone();
      }),
    );
  }

  void _openIfDone() {
    if (_isOpen || _detected.isNotEmpty) return;
    final verification = widget.verification;
    if (verification != null) {
      final hasAll = _subscriptions.keys.every(
        (threat) => threat.onlyEvents || _answers.containsKey(threat),
      );
      if (_timeout != null && !hasAll) return;
      _timeout?.cancel();
      _timeout = null;
      if (_unavailable(verification).isNotEmpty) return;
    }
    _timeout?.cancel();
    _timeout = null;
    _isOpen = true;
    _follow();
  }

  /// The required threats that this gate follows.
  Set<SecurityThreat> get _requiredNow => {
    for (final threat in _subscriptions.keys)
      if (!threat.onlyEvents &&
          (widget.verification?.required.contains(threat) ?? false))
        threat,
  };

  /// Starts to watch the age of each required answer, and stops for the others.
  void _follow() {
    final wanted = _continuous == null ? <SecurityThreat>{} : _requiredNow;
    for (final threat in {..._ages.keys, ..._graces.keys, ..._lost}) {
      if (!wanted.contains(threat)) _forget(threat);
    }
    for (final threat in wanted) {
      if (_ages.containsKey(threat) ||
          _graces.containsKey(threat) ||
          _lost.contains(threat)) {
        continue;
      }
      _answers[threat] ?? false ? _renew(threat) : _miss(threat);
    }
  }

  void _forget(SecurityThreat threat) {
    _ages.remove(threat)?.cancel();
    _graces.remove(threat)?.cancel();
    _lost.remove(threat);
    if (_graces.isEmpty && _lost.isEmpty) {
      _retryTimer?.cancel();
      _retryTimer = null;
    }
  }

  /// There is a clear answer.
  void _renew(SecurityThreat threat) {
    final wasLost = _lost.isNotEmpty;
    _forget(threat);
    final continuous = _continuous!;
    _ages[threat] = Timer(continuous.maxAge, () => _miss(threat));
    if (wasLost && _lost.isEmpty) continuous.onRestored?.call();
  }

  /// The answer is too old or not clear, so ask again.
  void _miss(SecurityThreat threat) {
    final continuous = _continuous;
    if (!mounted || continuous == null) return;
    _ages.remove(threat)?.cancel();
    if (!_lost.contains(threat)) {
      _graces[threat] ??= Timer(continuous.grace, () => _lose({threat}));
    }
    _retryTimer ??= Timer.periodic(continuous.retryEvery, (_) => _askAgain());
    _ask({threat});
  }

  void _lose(Set<SecurityThreat> threats) {
    final continuous = _continuous;
    if (!mounted || continuous == null) return;
    setState(() {
      for (final threat in threats) {
        _graces.remove(threat)?.cancel();
        _lost.add(threat);
      }
    });
    continuous.onLost?.call({..._lost});
  }

  void _askAgain() => _ask({..._graces.keys, ..._lost});

  void _ask(Set<SecurityThreat> threats) {
    final generation = _generation;
    for (final threat in threats) {
      if (!_asking.add(threat)) continue;
      _security
          .checkThreat(threat)
          .then<ThreatStatus?>((status) => status, onError: (Object _) => null)
          .then((status) {
            if (generation != _generation) return;
            _asking.remove(threat);
            if (!mounted || !_subscriptions.containsKey(threat)) return;
            // Only the stream can clear a threat that was found.
            final isFound = _detected.contains(threat);
            if (status != null &&
                (!isFound || status.state == ThreatState.detected)) {
              _update(threat, status);
            } else if (isFound && status != null && _isClear(threat, status)) {
              // It is verified, and still locked until the stream agrees.
              setState(() => _renew(threat));
            }
          });
    }
  }

  void _return() {
    final leftAt = _leftAt;
    _leftAt = null;
    final continuous = _continuous;
    if (leftAt == null || continuous == null) return;
    final away = DateTime.now().difference(leftAt);
    // Timers do not run while the system suspends the app. The clock was moved back
    // if the time is negative.
    if (!away.isNegative && away < continuous.maxAge) return;
    final threats = _requiredNow;
    if (threats.isEmpty) return;
    if (continuous.whenLost == GateFailure.close) _lose(threats);
    threats.forEach(_miss);
  }

  void _retry() {
    final verification = widget.verification;
    if (!mounted || _isOpen || verification == null || _timeout != null) return;
    final threats = _unavailable(verification);
    final attempt = ++_attempt;
    setState(() {
      threats.forEach(_answers.remove);
      _startTimeout();
    });
    for (final threat in threats) {
      // Not from the stream, which does not repeat the same answer.
      _security
          .checkThreat(threat)
          .then(
            (status) => _finishRetry(attempt, threat, status),
            onError: (Object _) => _finishRetry(
              attempt,
              threat,
              const ThreatStatus(ThreatState.unknown),
            ),
          );
    }
  }

  void _finishRetry(int attempt, SecurityThreat threat, ThreatStatus status) {
    if (!mounted || !_subscriptions.containsKey(threat)) return;
    // Only the stream can clear a threat that was found, and an old attempt only
    // counts if it found one.
    final isOld = attempt != _attempt || _detected.contains(threat);
    if (isOld && status.state != ThreatState.detected) return;
    _update(threat, status);
  }

  void _subscribe() {
    // Also in testing mode, where nobody would notice that production never locks.
    widget.lockOn.forEach(_security.warnIfNotConfigured);
    if (kDebugMode && widget.lockOn.contains(SecurityThreat.screenshot)) {
      debugPrint(
        'app_security_handler: SecurityGate ignores screenshot, because it never '
        'ends.',
      );
    }
    final verification = widget.verification;
    if (kDebugMode &&
        verification?.continuous != null &&
        verification!.required.intersection(widget.lockOn).isEmpty) {
      debugPrint(
        'app_security_handler: ContinuousVerification does nothing, because '
        'GateVerification.required has no threat of lockOn.',
      );
    }
    final lockOn = _security.mode == SecurityMode.testing
        ? const <SecurityThreat>{}
        : widget.lockOn.difference(const {SecurityThreat.screenshot});
    _subscriptions.removeWhere((threat, subscription) {
      if (lockOn.contains(threat)) return false;
      subscription.cancel();
      _detected.remove(threat);
      _answers.remove(threat);
      _forget(threat);
      return true;
    });
    for (final threat in lockOn) {
      _subscriptions[threat] ??= _security
          .onThreatWithCurrent(threat)
          .listen(
            (status) => _update(threat, status),
            // A check that fails says nothing about the threat.
            onError: (_) =>
                _update(threat, const ThreatStatus(ThreatState.unknown)),
          );
    }
  }

  void _update(SecurityThreat threat, ThreatStatus status) {
    final wasLocked = _detected.isNotEmpty;
    setState(() {
      switch (status.state) {
        case ThreatState.detected:
          _detected.add(threat);
        case ThreatState.notDetected:
          _detected.remove(threat);
        case ThreatState.unknown:
          // Not a reason to lock, and not a reason to unlock.
          break;
      }
      final isClear = _isClear(threat, status);
      _answers[threat] = isClear;
      _openIfDone();
      if (_continuous != null && _requiredNow.contains(threat)) {
        if (isClear) {
          _renew(threat);
        } else if (!_graces.containsKey(threat) && !_lost.contains(threat)) {
          _miss(threat);
        }
      }
    });
    if (!wasLocked && _detected.isNotEmpty) {
      widget.onLocked?.call({..._detected});
    }
  }

  static bool _isClear(SecurityThreat threat, ThreatStatus status) =>
      status.state != ThreatState.unknown &&
          status.source != ThreatSource.fallback ||
      isUnsupported(threat, status);

  @override
  Widget build(BuildContext context) {
    final isLocked = _detected.isNotEmpty;
    final verification = widget.verification;
    final isLost =
        _lost.isNotEmpty && _continuous?.whenLost == GateFailure.close;
    final isHidden = isLocked || isLost;
    return Stack(
      fit: StackFit.passthrough,
      textDirection: TextDirection.ltr,
      children: [
        // Always at the same place in the tree, so that the app keeps its state.
        Offstage(
          offstage: isHidden,
          child: TickerMode(
            enabled: !isHidden,
            child: ExcludeFocus(
              excluding: isHidden,
              child: _isOpen ? widget.child : const SizedBox.shrink(),
            ),
          ),
        ),
        if (!isLocked && (!_isOpen || isLost) && verification != null)
          Positioned.fill(
            // Screen readers say it when the text changes.
            child: Semantics(
              container: true,
              liveRegion: true,
              child: verification.builder(
                context,
                isLost
                    ? GateProgress(unavailable: {..._lost}, retry: _askAgain)
                    : _timeout != null
                    ? const GateProgress()
                    : GateProgress(
                        unavailable: _unavailable(verification),
                        retry: _retry,
                      ),
              ),
            ),
          ),
        if (isLocked)
          Positioned.fill(child: widget.lockedBuilder(context, {..._detected})),
      ],
    );
  }
}
