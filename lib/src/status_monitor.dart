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
  /// [interval] is read when the monitor starts and each time the app resumes. In
  /// between, the check repeats that often, or never if it is null.
  ///
  /// [repeat] replaces [check] for these repeats.
  ///
  /// [isSame] decides what counts as a repeat, by default equality.
  StatusMonitor({
    required this._check,
    Stream<T> Function()? nativeEvents,
    bool Function(T a, T b)? isSame,
    this._interval,
    this._repeat,
  }) : _openNativeEvents = nativeEvents,
       _isSame = isSame ?? ((a, b) => a == b);

  final Future<T> Function() _check;
  final Stream<T> Function()? _openNativeEvents;
  final bool Function(T a, T b) _isSame;
  final Duration? Function()? _interval;
  final Future<T> Function()? _repeat;

  late final _controller = StreamController<T>.broadcast(
    onListen: _start,
    onCancel: _stop,
  );
  StreamSubscription<T>? _nativeEvents;
  AppLifecycleListener? _lifecycle;
  Timer? _timer;
  int _running = 0;
  T? _last;

  /// Whether [_last] is from a configuration that does not count any more.
  bool _isOutdated = false;

  /// Those who joined meanwhile. They need the next answer, also if it is the same.
  final _waiting = <MultiStreamController<T>>{};

  /// Grows with every check and native event, so that a slow check cannot
  /// replace a newer answer.
  int _latest = 0;

  Stream<T> get stream => _controller.stream;

  /// Like [stream], but a listener that joins later also gets the current
  /// status, if it is known.
  late final Stream<T> streamWithCurrent = Stream.multi((controller) {
    final last = _last;
    if (last != null) {
      _isOutdated ? _waiting.add(controller) : controller.add(last);
    }
    final subscription = stream.listen(
      controller.add,
      onError: controller.addError,
    );
    controller.onCancel = () {
      _waiting.remove(controller);
      return subscription.cancel();
    };
  }, isBroadcast: true);

  void _start() {
    _lifecycle = AppLifecycleListener(
      onResume: () {
        _recheck();
        _startTimer();
      },
      onHide: _stopTimer,
    );
    _startTimer();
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

  /// Checks again now if someone listens, and reads the interval again.
  ///
  /// With [isOutdated], nobody who joins gets the last answer any more.
  void refresh({bool isOutdated = false}) {
    if (_lifecycle == null) return;
    if (isOutdated) _isOutdated = true;
    _startTimer();
    _recheck();
  }

  void _startTimer() {
    _stopTimer();
    final interval = _interval?.call();
    if (interval == null) return;
    // A check that takes longer than the interval must be able to finish.
    _timer = Timer.periodic(interval, (_) {
      if (_running == 0) _recheck(_repeat ?? _check);
    });
  }

  void _stopTimer() {
    _timer?.cancel();
    _timer = null;
  }

  Future<void> _stop() async {
    _stopTimer();
    _lifecycle?.dispose();
    _lifecycle = null;
    _latest++;
    _last = null;
    _isOutdated = false;
    final nativeEvents = _nativeEvents;
    _nativeEvents = null;
    await nativeEvents?.cancel();
  }

  Future<void> _recheck([Future<T> Function()? check]) async {
    final current = ++_latest;
    _running++;
    try {
      final status = await (check ?? _check)();
      if (current == _latest) _report(status);
    } catch (error, stackTrace) {
      if (current == _latest) {
        _controller.addError(error, stackTrace);
      }
    } finally {
      _running--;
    }
  }

  void _report(T status) {
    final last = _last;
    _isOutdated = false;
    final waiting = _waiting.toList();
    _waiting.clear();
    if (last != null && _isSame(last, status)) {
      for (final each in waiting) {
        each.add(status);
      }
      return;
    }
    _last = status;
    _controller.add(status);
  }
}
