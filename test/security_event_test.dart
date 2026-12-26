import 'dart:async';

import 'package:app_security_handler/app_security_handler.dart';
import 'package:app_security_handler/src/platform/security_platform.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

class _FakePlatform implements SecurityPlatform {
  final threats = <SecurityThreat, ThreatState>{};
  int threatChecks = 0;
  VpnState vpn = VpnState.inactive;
  Object? passcodeError;

  // Like the native side, each says the current status to its first listener.
  late final StreamController<VpnStatus> vpnEvents =
      StreamController<VpnStatus>.broadcast(
        onListen: () => vpnEvents.add(VpnStatus(vpn)),
      );
  late final StreamController<ScreenRecordingStatus> recordings =
      StreamController<ScreenRecordingStatus>.broadcast(
        onListen: () => recordings.add(ScreenRecordingStatus.notRecording),
      );
  final screenshots = StreamController<ScreenshotEvent>.broadcast();
  final calls = StreamController<CallState>.broadcast();

  @override
  Future<ThreatStatus> checkThreat(
    SecurityThreat threat,
    SecurityConfig config,
  ) async {
    threatChecks++;
    return ThreatStatus(threats[threat] ?? ThreatState.notDetected);
  }

  @override
  Future<VpnStatus> checkVpn() async => VpnStatus(vpn);

  @override
  Stream<VpnStatus> get onVpnChanged => vpnEvents.stream;

  @override
  Future<PasscodeStatus> checkPasscode() async {
    final error = passcodeError;
    if (error != null) throw error;
    return PasscodeStatus.notSet;
  }

  @override
  Future<DevModeStatus> checkDevMode() async => DevModeStatus.unknown;

  @override
  Stream<ScreenshotEvent> get onScreenshot => screenshots.stream;

  @override
  Stream<ScreenRecordingStatus> get onScreenRecording => recordings.stream;

  @override
  Stream<CallState> get onOngoingCall => calls.stream;

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  final binding = TestWidgetsFlutterBinding.ensureInitialized();
  late _FakePlatform platform;
  late AppSecurityHandler handler;
  late List<SecurityEvent> events;

  setUp(() {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    platform = _FakePlatform();
    handler = AppSecurityHandler.withPlatform(platform);
    events = [];
  });

  tearDown(() => debugDefaultTargetPlatformOverride = null);

  Map<String, ThreatState> states() => {
    for (final event in events) event.name: event.state,
  };

  Future<void> leaveAndReturn() {
    binding
      ..handleAppLifecycleStateChanged(AppLifecycleState.inactive)
      ..handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    return pumpEventQueue();
  }

  test('reports every check once, then only what changes', () async {
    platform.threats[SecurityThreat.root] = ThreatState.detected;
    final subscription = handler.onSecurityEvent.listen(events.add);
    await pumpEventQueue();
    expect(events, hasLength(SecurityThreat.standard.length + 4));
    expect(states(), {
      for (final threat in SecurityThreat.standard)
        threat.name: ThreatState.notDetected,
      'root': ThreatState.detected,
      // Tests are not obfuscated.
      'obfuscationIssues': ThreatState.detected,
      'vpn': ThreatState.notDetected,
      'passcodeNotSet': ThreatState.detected,
      'devMode': ThreatState.unknown,
      'screenRecording': ThreatState.notDetected,
    });

    events.clear();
    await leaveAndReturn();
    expect(events, isEmpty);

    platform.threats[SecurityThreat.locationSpoofing] = ThreatState.detected;
    platform.vpn = VpnState.active;
    await leaveAndReturn();
    expect(states(), {
      'locationSpoofing': ThreatState.detected,
      'vpn': ThreatState.detected,
    });

    events.clear();
    platform.screenshots
      ..add(ScreenshotEvent.taken)
      ..add(ScreenshotEvent.taken);
    platform.recordings.add(ScreenRecordingStatus.recording);
    platform.calls.add(CallState.started);
    await pumpEventQueue();
    // Different checks have no fixed order.
    expect(
      events.map((event) => event.name),
      unorderedEquals([
        'screenshot',
        'screenshot',
        'screenRecording',
        'ongoingCall',
      ]),
    );
    expect(states().values.toSet(), {ThreatState.detected});
    await subscription.cancel();
  });

  test('keeps the details of each check', () async {
    platform.threats[SecurityThreat.hooks] = ThreatState.detected;
    final subscription = handler.onSecurityEvent.listen(events.add);
    await pumpEventQueue();
    final hooks = events.whereType<ThreatEvent>().singleWhere(
      (event) => event.threat == SecurityThreat.hooks,
    );
    expect(hooks.status, const ThreatStatus(ThreatState.detected));
    expect(
      events.whereType<VpnEvent>().single.status,
      const VpnStatus(VpnState.inactive),
    );
    expect('$hooks', 'SecurityEvent(hooks: detected)');
    await subscription.cancel();
  });

  test(
    'a later listener gets the current results without new checks',
    () async {
      final others = [
        handler.onVpnChanged.listen((_) {}),
        handler.onPasscode.listen((_) {}),
        handler.onThreat(SecurityThreat.root).listen((_) {}),
        handler.onSecurityEvent.listen((_) {}),
      ];
      await pumpEventQueue();
      final checks = platform.threatChecks;
      expect(checks, SecurityThreat.standard.length);
      others.add(handler.onSecurityEvent.listen(events.add));
      await pumpEventQueue();
      expect(events, hasLength(SecurityThreat.standard.length + 4));
      expect(platform.threatChecks, checks);
      for (final other in others) {
        await other.cancel();
      }
    },
  );

  test('one check that fails does not stop the others', () async {
    platform.passcodeError = StateError('x');
    final errors = <Object>[];
    final subscription = handler.onSecurityEvent.listen(
      events.add,
      onError: errors.add,
    );
    await pumpEventQueue();
    expect(errors.single, isA<StateError>());
    expect(events, hasLength(SecurityThreat.standard.length + 3));
    await subscription.cancel();
  });

  test('stops everything with the last listener', () async {
    await handler.onSecurityEvent.listen(events.add).cancel();
    await pumpEventQueue();
    final checks = platform.threatChecks;
    await leaveAndReturn();
    expect(platform.threatChecks, checks);
    expect(events, isEmpty);
    for (final source in [
      platform.vpnEvents,
      platform.recordings,
      platform.screenshots,
      platform.calls,
    ]) {
      expect(source.hasListener, isFalse);
    }
  });

  test('does not ask for calls on iOS', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
    final subscription = handler.onSecurityEvent.listen(events.add);
    expect(platform.calls.hasListener, isFalse);
    await subscription.cancel();
  });
}
