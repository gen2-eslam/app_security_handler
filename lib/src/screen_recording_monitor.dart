import 'dart:async';

import 'platform/security_platform.dart';
import 'screen_recording_status.dart';

/// Gives every listener the current status first, then each change.
///
/// The native side only reports the current status to the first listener. A
/// listener that joins later would hear nothing and miss a running recording.
class ScreenRecordingMonitor {
  ScreenRecordingMonitor(this._platform);

  final SecurityPlatform _platform;
  final _listeners = <MultiStreamController<ScreenRecordingStatus>>{};
  StreamSubscription<ScreenRecordingStatus>? _nativeEvents;
  ScreenRecordingStatus? _last;

  late final Stream<ScreenRecordingStatus> stream = Stream.multi((controller) {
    final last = _last;
    if (last != null) controller.add(last);
    _listeners.add(controller);
    controller.onCancel = () => _remove(controller);
    _nativeEvents ??= _platform.onScreenRecording.listen(
      _report,
      onError: _reportError,
    );
  }, isBroadcast: true);

  void _report(ScreenRecordingStatus status) {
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

  Future<void> _remove(
    MultiStreamController<ScreenRecordingStatus> listener,
  ) async {
    _listeners.remove(listener);
    if (_listeners.isNotEmpty) return;
    // Nothing is watched from here on, so the last status can become wrong.
    _last = null;
    final nativeEvents = _nativeEvents;
    _nativeEvents = null;
    await nativeEvents?.cancel();
  }
}
