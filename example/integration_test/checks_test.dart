import 'dart:io';

import 'package:app_security_handler/app_security_handler.dart';
import 'package:app_security_handler_example/benchmark.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

/// Runs the real native code: `flutter test integration_test`.
void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('every check gives an answer of its own', (_) async {
    final notHere = Platform.isIOS
        ? {
            SecurityThreat.adb,
            // Without `trustedTime`.
            SecurityThreat.timeSpoofing,
            SecurityThreat.multiInstance,
            SecurityThreat.unsecureWifi,
            SecurityThreat.automation,
            SecurityThreat.bootloader,
            SecurityThreat.untrustedAccessibility,
            SecurityThreat.untrustedKeyboard,
          }
        : {SecurityThreat.deviceIdChanged};
    for (final threat in SecurityThreat.values) {
      final status = await AppSecurityHandler.instance.checkThreat(threat);
      debugPrint('CHECK ${threat.name} ${status.state.name} ${status.details}');
      final details = status.details;
      if (notHere.contains(threat)) {
        expect(details, ['notSupported'], reason: threat.name);
      } else if (threat != SecurityThreat.bootloader) {
        expect(details, isNot(contains('notSupported')), reason: threat.name);
      }
      // A crash in the native code, or an answer that never came.
      expect(details, isNot(contains('timeout')), reason: threat.name);
      expect(
        details.where((detail) => detail.startsWith('error:')),
        isEmpty,
        reason: threat.name,
      );
    }
  });

  testWidgets('the app runs in its own process without a finding', (_) async {
    final hooks = await AppSecurityHandler.instance.checkThreat(
      SecurityThreat.hooks,
    );
    expect(hooks.state, ThreatState.notDetected, reason: '${hooks.details}');
  });

  testWidgets('the benchmark runs', (_) async {
    final lines = await benchmark(runs: 2);
    expect(lines, hasLength(SecurityThreat.values.length));
  });
}
