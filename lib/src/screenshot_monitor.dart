import 'dart:async';

import 'platform/security_platform.dart';
import 'screenshot_event.dart';

/// Makes sure every listener learns that detection is not supported.
///
/// The native side only says so to the first listener. A listener that joins
/// later would hear nothing and could take that for "no screenshots".
class ScreenshotMonitor {
  ScreenshotMonitor(this._platform);

  final SecurityPlatform _platform;
  bool _unsupported = false;

  late final Stream<ScreenshotEvent> stream = Stream.multi((controller) {
    if (_unsupported) {
      controller.add(ScreenshotEvent.unsupported);
      return;
    }
    final subscription = _platform.onScreenshot.listen((event) {
      if (event == ScreenshotEvent.unsupported) _unsupported = true;
      controller.add(event);
    }, onError: controller.addError);
    controller.onCancel = subscription.cancel;
  }, isBroadcast: true);
}
