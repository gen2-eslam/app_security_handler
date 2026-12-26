import 'dart:async';

import 'package:flutter/widgets.dart';

import 'platform/security_platform.dart';

/// Removes a copied text again after a while.
class SensitiveClipboard {
  SensitiveClipboard(this._platform);

  final SecurityPlatform _platform;
  Timer? _timer;
  AppLifecycleListener? _lifecycle;

  /// Grows with every copy, so that an old removal leaves a newer text alone.
  int _latest = 0;

  Future<void> copy(String text, Duration clearAfter) async {
    if (clearAfter <= Duration.zero) {
      throw ArgumentError.value(clearAfter, 'clearAfter', 'must be positive');
    }
    final current = ++_latest;
    _cancel();
    await _platform.copySensitive(text, clearAfter);
    if (current != _latest) return;
    _timer = Timer(clearAfter, () => _clear(current));
  }

  Future<void> _clear(int current) async {
    final isDone = await _tryToClear();
    if (current != _latest) return;
    if (isDone) {
      _cancel();
    } else {
      // Android only lets the app in front look at the clipboard.
      _lifecycle ??= AppLifecycleListener(onResume: () => _clear(current));
    }
  }

  Future<bool> _tryToClear() async {
    try {
      return await _platform.clearSensitive();
    } catch (_) {
      // Nobody waits for this. Try again when the app returns.
      return false;
    }
  }

  void _cancel() {
    _timer?.cancel();
    _timer = null;
    _lifecycle?.dispose();
    _lifecycle = null;
  }
}
