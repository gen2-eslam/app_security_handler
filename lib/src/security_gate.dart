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
/// meanwhile. It happens once: later checks run behind the app.
@immutable
class GateVerification {
  const GateVerification({
    required this.builder,
    this.timeout = const Duration(seconds: 10),
    this.required = const {},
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

  @override
  void initState() {
    super.initState();
    _subscribe();
    if (!_isOpen) _startTimeout();
    _openIfDone();
    _configured = _security.onConfigured.listen(
      (_) => setState(() {
        _subscribe();
        _openIfDone();
      }),
    );
  }

  @override
  void didUpdateWidget(SecurityGate oldWidget) {
    super.didUpdateWidget(oldWidget);
    _subscribe();
    _openIfDone();
  }

  @override
  void dispose() {
    _timeout?.cancel();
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
    final lockOn = _security.mode == SecurityMode.testing
        ? const <SecurityThreat>{}
        : widget.lockOn.difference(const {SecurityThreat.screenshot});
    _subscriptions.removeWhere((threat, subscription) {
      if (lockOn.contains(threat)) return false;
      subscription.cancel();
      _detected.remove(threat);
      _answers.remove(threat);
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
      _answers[threat] =
          status.state != ThreatState.unknown &&
              status.source != ThreatSource.fallback ||
          // Android has the bootloader check, so there it is a missing answer.
          status.details.contains('notSupported') &&
              !(threat == SecurityThreat.bootloader &&
                  defaultTargetPlatform == TargetPlatform.android);
      _openIfDone();
    });
    if (!wasLocked && _detected.isNotEmpty) {
      widget.onLocked?.call({..._detected});
    }
  }

  @override
  Widget build(BuildContext context) {
    final isLocked = _detected.isNotEmpty;
    final verification = widget.verification;
    return Stack(
      fit: StackFit.passthrough,
      textDirection: TextDirection.ltr,
      children: [
        // Always at the same place in the tree, so that the app keeps its state.
        Offstage(
          offstage: isLocked,
          child: TickerMode(
            enabled: !isLocked,
            child: ExcludeFocus(
              excluding: isLocked,
              child: _isOpen ? widget.child : const SizedBox.shrink(),
            ),
          ),
        ),
        if (!isLocked && !_isOpen && verification != null)
          Positioned.fill(
            // Screen readers say it when the text changes.
            child: Semantics(
              container: true,
              liveRegion: true,
              child: verification.builder(
                context,
                _timeout != null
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
