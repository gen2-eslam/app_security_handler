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
  StatusMonitor({required this._check, Stream<T> Function()? nativeEvents})
    : _openNativeEvents = nativeEvents;

  final Future<T> Function() _check;
  final Stream<T> Function()? _openNativeEvents;

  late final _controller = StreamController<T>.broadcast(
    onListen: _start,
    onCancel: _stop,
  );
  StreamSubscription<T>? _nativeEvents;
  AppLifecycleListener? _lifecycle;
  T? _last;

  Stream<T> get stream => _controller.stream;

  void _start() {
    _lifecycle = AppLifecycleListener(onResume: _recheck);
    final openNativeEvents = _openNativeEvents;
    if (openNativeEvents == null) {
      _recheck();
    } else {
      _nativeEvents = openNativeEvents().listen(
        _report,
        onError: _controller.addError,
      );
    }
  }

  Future<void> _stop() async {
    _lifecycle?.dispose();
    _lifecycle = null;
    _last = null;
    final nativeEvents = _nativeEvents;
    _nativeEvents = null;
    await nativeEvents?.cancel();
  }

  Future<void> _recheck() async {
    final session = _lifecycle;
    try {
      final status = await _check();
      if (identical(session, _lifecycle)) _report(status);
    } catch (error, stackTrace) {
      if (identical(session, _lifecycle)) {
        _controller.addError(error, stackTrace);
      }
    }
  }

  void _report(T status) {
    if (status == _last) return;
    _last = status;
    _controller.add(status);
  }
}
