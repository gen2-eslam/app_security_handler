import 'dart:async';

import 'package:flutter/widgets.dart';

/// Emits the status of one check to its listeners, without repeats.
///
/// It runs the check again each time the app resumes: the system can suspend
/// the app in the background, so a change made there might not produce a native
/// event.
class StatusMonitor<T extends Object> {
  /// [nativeEvents] must report the current status first. Without it, the
  /// monitor runs [check] when the first listener joins.
  ///
  /// [isSame] decides what counts as a repeat, by default equality.
  StatusMonitor({
    required this._check,
    Stream<T> Function()? nativeEvents,
    bool Function(T a, T b)? isSame,
  }) : _openNativeEvents = nativeEvents,
       _isSame = isSame ?? ((a, b) => a == b);

  final Future<T> Function() _check;
  final Stream<T> Function()? _openNativeEvents;
  final bool Function(T a, T b) _isSame;

  late final _controller = StreamController<T>.broadcast(
    onListen: _start,
    onCancel: _stop,
  );
  StreamSubscription<T>? _nativeEvents;
  AppLifecycleListener? _lifecycle;
  T? _last;

  /// Grows with every check and native event, so that a slow check cannot
  /// replace a newer answer.
  int _latest = 0;

  Stream<T> get stream => _controller.stream;

  /// Like [stream], but a listener that joins later also gets the current
  /// status, if it is known.
  late final Stream<T> streamWithCurrent = Stream.multi((controller) {
    final last = _last;
    if (last != null) controller.add(last);
    final subscription = stream.listen(
      controller.add,
      onError: controller.addError,
    );
    controller.onCancel = subscription.cancel;
  }, isBroadcast: true);

  void _start() {
    _lifecycle = AppLifecycleListener(onResume: _recheck);
    final openNativeEvents = _openNativeEvents;
    if (openNativeEvents == null) {
      _recheck();
    } else {
      _nativeEvents = openNativeEvents().listen((status) {
        _latest++;
        _report(status);
      }, onError: _controller.addError);
    }
  }

  Future<void> _stop() async {
    _lifecycle?.dispose();
    _lifecycle = null;
    _latest++;
    _last = null;
    final nativeEvents = _nativeEvents;
    _nativeEvents = null;
    await nativeEvents?.cancel();
  }

  Future<void> _recheck() async {
    final current = ++_latest;
    try {
      final status = await _check();
      if (current == _latest) _report(status);
    } catch (error, stackTrace) {
      if (current == _latest) {
        _controller.addError(error, stackTrace);
      }
    }
  }

  void _report(T status) {
    final last = _last;
    if (last != null && _isSame(last, status)) return;
    _last = status;
    _controller.add(status);
  }
}
