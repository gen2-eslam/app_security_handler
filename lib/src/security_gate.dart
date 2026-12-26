import 'dart:async';

import 'package:flutter/widgets.dart';

import 'app_security_handler.dart';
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

  /// Call `configure` before the gate is built.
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

  @override
  void initState() {
    super.initState();
    _subscribe();
  }

  @override
  void didUpdateWidget(SecurityGate oldWidget) {
    super.didUpdateWidget(oldWidget);
    _subscribe();
  }

  @override
  void dispose() {
    for (final subscription in _subscriptions.values) {
      subscription.cancel();
    }
    super.dispose();
  }

  void _subscribe() {
    final security = widget.security ?? AppSecurityHandler.instance;
    _subscriptions.removeWhere((threat, subscription) {
      if (widget.lockOn.contains(threat)) return false;
      subscription.cancel();
      _detected.remove(threat);
      return true;
    });
    for (final threat in widget.lockOn) {
      _subscriptions[threat] ??= security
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
