import 'dart:async';

/// Gives every listener the current status first, then each change.
///
/// The native side only reports the current status to the first listener. A
/// listener that joins later would hear nothing, and miss for example a running
/// recording or call.
class CurrentStatusMonitor<T extends Object> {
  /// [asCurrent] turns the last change into what a later listener should get.
  CurrentStatusMonitor(this._openNativeEvents, {T Function(T last)? asCurrent})
    : _asCurrent = asCurrent ?? ((last) => last);

  final Stream<T> Function() _openNativeEvents;
  final T Function(T last) _asCurrent;
  final _listeners = <MultiStreamController<T>>{};
  StreamSubscription<T>? _nativeEvents;
  T? _last;

  late final Stream<T> stream = Stream.multi((controller) {
    final last = _last;
    if (last != null) controller.add(_asCurrent(last));
    _listeners.add(controller);
    controller.onCancel = () => _remove(controller);
    _nativeEvents ??= _openNativeEvents().listen(
      _report,
      onError: _reportError,
    );
  }, isBroadcast: true);

  void _report(T status) {
    if (status == _last) return;
    _last = status;
    for (final listener in _listeners.toList()) {
      listener.add(status);
    }
  }

  void _reportError(Object error, StackTrace stackTrace) {
    for (final listener in _listeners.toList()) {
      listener.addError(error, stackTrace);
    }
  }

  Future<void> _remove(MultiStreamController<T> listener) async {
    _listeners.remove(listener);
    if (_listeners.isNotEmpty) return;
    // Nothing is watched from here on, so the last status can become wrong.
    _last = null;
    final nativeEvents = _nativeEvents;
    _nativeEvents = null;
    await nativeEvents?.cancel();
  }
}
