import 'dart:io';

import 'package:app_security_handler/app_security_handler.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';

/// Measures how long each check takes on this device:
///
/// ```sh
/// flutter run --profile -t lib/benchmark.dart
/// ```
///
/// The time is from Dart to the native code and back, one check at a time. It
/// prints the results and sends nothing.
Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const SizedBox());
  for (final line in await benchmark()) {
    debugPrint(line);
  }
}

/// Runs each check [runs] times. The first run is apart, because it also loads
/// what the later ones use again.
Future<List<String>> benchmark({int runs = 20}) async {
  final security = AppSecurityHandler.instance;
  const mode = kReleaseMode
      ? 'release'
      : kProfileMode
      ? 'profile'
      : 'debug';
  final lines = [
    'BENCH ${Platform.operatingSystemVersion}, $mode, n=$runs, milliseconds',
    'BENCH check first median p95 state reason',
  ];
  for (final threat in SecurityThreat.values) {
    if (threat.isOnlyAnEvent) continue;
    final times = <int>[];
    late ThreatStatus status;
    for (var i = 0; i <= runs; i++) {
      // These share a scan for a second, which would hide how long it takes.
      if (threat.usesMemoryScan) {
        await Future<void>.delayed(const Duration(milliseconds: 1100));
      }
      final watch = Stopwatch()..start();
      status = await security.checkThreat(threat);
      times.add(watch.elapsedMicroseconds);
    }
    final first = times.removeAt(0);
    times.sort();
    String ms(int micros) => (micros / 1000).toStringAsFixed(2);
    // What was found can name apps on this device, so only a missing answer
    // gives its reason.
    final reason = status.state == ThreatState.unknown ? status.details : '';
    lines.add(
      'BENCH ${threat.name} ${ms(first)} ${ms(times[times.length ~/ 2])} '
      '${ms(times[(times.length * 0.95).floor()])} ${status.state.name} $reason',
    );
  }

  // Both together, with one scan.
  await Future<void>.delayed(const Duration(milliseconds: 1100));
  final both = Stopwatch()..start();
  await Future.wait([
    security.checkThreat(SecurityThreat.hooks),
    security.checkMemoryIntegrity(),
  ]);
  lines.add('BENCH hooks with memoryTampering ${both.elapsedMilliseconds} ms');

  final watch = Stopwatch()..start();
  final all = await security.checkAllThreats();
  final unknown = all.values
      .where((status) => status.state == ThreatState.unknown)
      .length;
  lines.add(
    'BENCH checkAllThreats ${watch.elapsedMilliseconds} ms, '
    '${all.length - unknown} of ${all.length} answered',
  );
  return lines;
}

extension on SecurityThreat {
  bool get usesMemoryScan =>
      this == SecurityThreat.hooks || this == SecurityThreat.memoryTampering;

  bool get isOnlyAnEvent => const {
    SecurityThreat.screenshot,
    SecurityThreat.screenRecording,
    SecurityThreat.ongoingCall,
  }.contains(this);
}
