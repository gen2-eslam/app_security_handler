import 'dart:async';

import 'package:flutter/foundation.dart';

import 'platform/security_platform.dart';
import 'screen_protection.dart';

/// Knows who wants each protection, and turns it off only when nobody does.
class ScreenProtections {
  ScreenProtections(this._platform);

  final SecurityPlatform _platform;

  /// What the app turned on itself, with one of the `set` methods.
  final _byApp = <ScreenProtection>{};

  /// What each open page wants.
  final _byPage = <Object, Set<ScreenProtection>>{};

  /// What the platform was last told to turn on.
  final _sent = <ScreenProtection>{};

  bool _isAllowed = true;

  /// While false, nothing is on, but what is wanted is remembered.
  set isAllowed(bool value) {
    _isAllowed = value;
    _update();
  }

  /// Returns what the platform answers.
  Future<bool> set(ScreenProtection protection, {required bool enabled}) async {
    enabled ? _byApp.add(protection) : _byApp.remove(protection);
    return (!enabled || _isAllowed) && await _send(protection);
  }

  /// Like [set] with false, but only asks the platform if it was on.
  void release(ScreenProtection protection) {
    _byApp.remove(protection);
    _update();
  }

  /// Replaces what [page] wants. An empty set lets go of everything.
  void hold(Object page, Set<ScreenProtection> wanted) {
    wanted.isEmpty ? _byPage.remove(page) : _byPage[page] = {...wanted};
    _update();
  }

  bool _isWanted(ScreenProtection protection) =>
      _isAllowed &&
      (_byApp.contains(protection) ||
          _byPage.values.any((wanted) => wanted.contains(protection)));

  void _update() {
    for (final protection in ScreenProtection.values) {
      if (_isWanted(protection) == _sent.contains(protection)) continue;
      unawaited(
        _send(protection).then<void>(
          (_) {},
          // Nobody waits for this answer.
          onError: (Object error) {
            if (kDebugMode) {
              debugPrint('app_security_handler: ${protection.name}: $error');
            }
          },
        ),
      );
    }
  }

  Future<bool> _send(ScreenProtection protection) async {
    final enabled = _isWanted(protection);
    enabled ? _sent.add(protection) : _sent.remove(protection);
    try {
      return await _platform.setProtection(protection, enabled);
    } catch (_) {
      // Try again at the next change.
      if (enabled) _sent.remove(protection);
      rethrow;
    }
  }
}
