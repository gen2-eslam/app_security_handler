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

  /// The app. It keeps its state while it is hidden, and is visible until the
  /// first checks finish.
  final Widget child;

  /// Called when the app becomes locked, for example to sign the user out.
  final void Function(Set<SecurityThreat> threats)? onLocked;

  final AppSecurityHandler? security;

  @override
  State<SecurityGate> createState() => _SecurityGateState();
}

class _SecurityGateState extends State<SecurityGate> {
  final _subscriptions = <SecurityThreat, StreamSubscription<ThreatStatus>>{};
  final _detected = <SecurityThreat>{};
  late final AppSecurityHandler _security =
      widget.security ?? AppSecurityHandler.instance;
  late final StreamSubscription<void> _configured;

  @override
  void initState() {
    super.initState();
    _subscribe();
    _configured = _security.onConfigured.listen((_) => setState(_subscribe));
  }

  @override
  void didUpdateWidget(SecurityGate oldWidget) {
    super.didUpdateWidget(oldWidget);
    _subscribe();
  }

  @override
  void dispose() {
    _configured.cancel();
    for (final subscription in _subscriptions.values) {
      subscription.cancel();
    }
    super.dispose();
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
      return true;
    });
    for (final threat in lockOn) {
      _subscriptions[threat] ??= _security
          .onThreatWithCurrent(threat)
          .listen(
            (status) => _update(threat, status.state),
            // A check that fails says nothing about the threat.
            onError: (_) {},
          );
    }
  }

  void _update(SecurityThreat threat, ThreatState state) {
    final wasLocked = _detected.isNotEmpty;
    switch (state) {
      case ThreatState.detected:
        setState(() => _detected.add(threat));
      case ThreatState.notDetected:
        setState(() => _detected.remove(threat));
      case ThreatState.unknown:
        // Not a reason to lock, and not a reason to unlock.
        return;
    }
    if (!wasLocked && _detected.isNotEmpty) {
      widget.onLocked?.call({..._detected});
    }
  }

  @override
  Widget build(BuildContext context) {
    final isLocked = _detected.isNotEmpty;
    return Stack(
      fit: StackFit.passthrough,
      textDirection: TextDirection.ltr,
      children: [
        // Always at the same place in the tree, so that the app keeps its state.
        Offstage(
          offstage: isLocked,
          child: TickerMode(
            enabled: !isLocked,
            child: ExcludeFocus(excluding: isLocked, child: widget.child),
          ),
        ),
        if (isLocked)
          Positioned.fill(child: widget.lockedBuilder(context, {..._detected})),
      ],
    );
  }
}
