import 'dart:async';

import 'package:app_security_handler/app_security_handler.dart';
import 'package:app_security_handler/src/platform/method_channel_security.dart';
import 'package:app_security_handler/src/security_monitoring.dart';
import 'package:app_security_handler/src/threat_checker.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

ServerVerdict _verdict(List<String> apps, {String? playProtect}) =>
    ServerVerdict.fromJson({
      'isDeviceGenuine': true,
      'accessRisk': {'appsDetected': apps},
      'playProtect': ?playProtect,
    });

void main() {
  final messenger =
      TestWidgetsFlutterBinding.ensureInitialized().defaultBinaryMessenger;
  const channel = MethodChannel('app_security_handler');
  const controlling = AppCapability.controlling;

  group('reads from JSON', () {
    test('every value that Google describes', () {
      const expected = {
        'KNOWN_INSTALLED': (AppCapability.installed, true),
        'UNKNOWN_INSTALLED': (AppCapability.installed, false),
        'KNOWN_CAPTURING': (AppCapability.capturing, true),
        'UNKNOWN_CAPTURING': (AppCapability.capturing, false),
        'KNOWN_CONTROLLING': (AppCapability.controlling, true),
        'UNKNOWN_CONTROLLING': (AppCapability.controlling, false),
        'KNOWN_OVERLAYS': (AppCapability.overlays, true),
        'UNKNOWN_OVERLAYS': (AppCapability.overlays, false),
      };
      for (final MapEntry(key: text, value: (capability, isKnown))
          in expected.entries) {
        final signal = _verdict([text]).accessRisk!.signals.single;
        expect(signal.capability, capability);
        expect(signal.isKnownToPlay, isKnown);
      }
      expect(_verdict([...expected.keys]).accessRisk!.signals, hasLength(8));
      const states = {
        'NO_ISSUES': PlayProtectState.noIssues,
        'NO_DATA': PlayProtectState.noData,
        'POSSIBLE_RISK': PlayProtectState.possibleRisk,
        'MEDIUM_RISK': PlayProtectState.mediumRisk,
        'HIGH_RISK': PlayProtectState.highRisk,
        'UNEVALUATED': PlayProtectState.unevaluated,
      };
      for (final MapEntry(key: text, value: state) in states.entries) {
        expect(_verdict([], playProtect: text).playProtect, state);
      }
      expect(states.values.where((s) => s.hasFoundApps), [
        PlayProtectState.mediumRisk,
        PlayProtectState.highRisk,
      ]);
    });

    test('a new value of Google as other', () {
      final verdict = _verdict([
        'UNKNOWN_LISTENING',
        'KNOWN_INSTALLED',
      ], playProtect: 'NEW');
      expect(verdict.accessRisk!.signals, {
        AccessSignal.other,
        AccessSignal.knownInstalled,
      });
      expect(verdict.playProtect, PlayProtectState.other);
      expect(PlayProtectState.other.hasFoundApps, isFalse);
      final report = AccessRiskReport.of(verdict, DateTime(2026));
      expect(report.stateOf(AppCapability.other), SignalState.found);
    });

    test('a wrong type as unknown, and keeps the rest of the verdict', () {
      for (final json in <Map<String, Object?>>[
        {'accessRisk': 'KNOWN_INSTALLED'},
        {
          'accessRisk': ['KNOWN_INSTALLED'],
        },
        {
          'accessRisk': {'appsDetected': 'KNOWN_INSTALLED'},
        },
        {
          'accessRisk': {
            'appsDetected': [1],
          },
        },
        {'playProtect': true},
      ]) {
        final verdict = ServerVerdict.fromJson({
          'isDeviceGenuine': false,
          ...json,
        });
        expect(verdict.isDeviceGenuine, isFalse);
        expect(verdict.accessRisk?.isEvaluated ?? false, isFalse);
        if (json.containsKey('playProtect')) {
          expect(verdict.playProtect, PlayProtectState.other);
        } else {
          expect(verdict.accessRisk, isNotNull);
        }
      }
    });
  });

  test('tells found, not found, not evaluated and not reported apart', () {
    SignalState state(Map<String, Object?> json) => AccessRiskReport.of(
      ServerVerdict.fromJson(json),
      DateTime(2026),
    ).stateOf(controlling);

    Map<String, Object?> apps(List<String> apps) => {
      'accessRisk': {'appsDetected': apps},
    };
    expect(state(apps(['KNOWN_CONTROLLING'])), SignalState.found);
    expect(state(apps(['KNOWN_INSTALLED'])), SignalState.notFound);
    expect(
      state({'accessRisk': const <String, Object?>{}}),
      SignalState.notEvaluated,
    );
    expect(state(apps([])), SignalState.notEvaluated);
    expect(state({}), SignalState.notReported);
    expect(state({'accessRisk': null}), SignalState.notReported);
    expect(
      const AccessRiskReport.noAnswer().stateOf(controlling),
      SignalState.noAnswer,
    );
  });

  group('the newest report', () {
    late ThreatChecker checker;
    late FutureOr<ServerVerdict> Function() answer;
    late List<AccessRiskReport> reports;
    late int proofs;

    SecurityConfig config({Duration timeout = const Duration(seconds: 5)}) =>
        SecurityConfig(
          serverVerification: ServerVerification(
            challenge: () async => '0123456789abcdef',
            verify: (_) async => answer(),
            androidCloudProjectNumber: 1,
            timeout: timeout,
          ),
        );

    setUp(() {
      debugDefaultTargetPlatformOverride = TargetPlatform.android;
      proofs = 0;
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'checkThreat') return {'state': 'inactive'};
        if (call.method != 'requestIntegrityProof') return null;
        proofs++;
        return {'type': 'playIntegrity', 'token': 't'};
      });
      answer = () => _verdict(['UNKNOWN_CONTROLLING']);
      checker = ThreatChecker(MethodChannelSecurity())..config = config();
      reports = [];
      final subscription = checker.onAccessRisk.listen(reports.add);
      addTearDown(subscription.cancel);
    });

    tearDown(() {
      messenger.setMockMethodCallHandler(channel, null);
      debugDefaultTargetPlatformOverride = null;
    });

    test('has no answer without a server, or before one', () async {
      expect(checker.accessRisk.stateOf(controlling), SignalState.noAnswer);
      answer = () => throw Exception('offline');
      final failed = await checker.checkAccessRisk();
      expect(failed, const AccessRiskReport.noAnswer());
      checker.config = SecurityConfig();
      expect(await checker.checkAccessRisk(), failed);
      expect(proofs, 1);
      expect(reports, isEmpty);
    });

    test('comes with every verdict that a check asks for', () async {
      final before = DateTime.now();
      await checker.check(SecurityThreat.root);
      final first = checker.accessRisk;
      expect(first.stateOf(controlling), SignalState.found);
      expect(first.isCurrent, isTrue);
      expect(first.checkedAt!.isBefore(before), isFalse);
      // A reused verdict brings nothing new.
      await checker.check(SecurityThreat.root, canReuse: true);
      expect(proofs, 1);
      // For a sensitive action, this does not wait for `reuseFor`.
      answer = () => _verdict(['KNOWN_INSTALLED']);
      final second = await checker.checkAccessRisk();
      expect(proofs, 2);
      expect(second.stateOf(controlling), SignalState.notFound);
      await pumpEventQueue();
      expect(reports, [first, second]);
    });

    test('becomes an old one after a failure, and not a clean one', () async {
      final first = await checker.checkAccessRisk();
      answer = () => throw Exception('offline');
      final old = await checker.checkAccessRisk();
      await checker.checkAccessRisk();
      expect(old.isCurrent, isFalse);
      expect(old.stateOf(controlling), SignalState.found);
      expect(old.checkedAt, first.checkedAt);
      // Once, and not for each failure.
      await pumpEventQueue();
      expect(reports, [first, old]);
    });

    test('is unknown if the next verdict does not say it', () async {
      await checker.checkAccessRisk();
      answer = () => ServerVerdict(
        isDeviceGenuine: true,
        accessRisk: AccessRisk(const {}),
      );
      final empty = await checker.checkAccessRisk();
      expect(empty.stateOf(controlling), SignalState.notEvaluated);
      answer = () => const ServerVerdict(isDeviceGenuine: true);
      final missing = await checker.checkAccessRisk();
      expect(missing.stateOf(controlling), SignalState.notReported);
    });

    test('keeps the time of the request if the verdict is late', () async {
      final late = Completer<ServerVerdict>();
      answer = () => late.future;
      checker.config = config(timeout: const Duration(milliseconds: 20));
      final failed = await checker.checkAccessRisk();
      expect(failed.stateOf(controlling), SignalState.noAnswer);
      final afterwards = DateTime.now();
      late.complete(_verdict(['UNKNOWN_CONTROLLING']));
      await pumpEventQueue();
      expect(reports.single.checkedAt!.isBefore(afterwards), isTrue);
      expect(reports.single.isCurrent, isTrue);
    });

    test('ignores a late answer that is older, or of an old setup', () async {
      final late = Completer<ServerVerdict>();
      final answers = <FutureOr<ServerVerdict>>[
        late.future,
        _verdict(['KNOWN_INSTALLED']),
      ];
      answer = () => answers.removeAt(0);
      checker.config = config(timeout: const Duration(milliseconds: 20));
      await checker.checkAccessRisk();
      final newer = await checker.checkAccessRisk();
      late.complete(_verdict(['UNKNOWN_CONTROLLING']));
      await pumpEventQueue();
      expect(checker.accessRisk, newer);
      expect(reports, [newer]);

      final other = Completer<ServerVerdict>();
      answer = () => other.future;
      checker.config = config(timeout: const Duration(milliseconds: 20));
      await checker.checkAccessRisk();
      checker.config = config();
      other.complete(_verdict(['UNKNOWN_CONTROLLING']));
      await pumpEventQueue();
      expect(checker.accessRisk.stateOf(controlling), SignalState.noAnswer);
      expect(reports, [newer]);
    });

    test('is already the new one when listeners hear of it', () async {
      final seen = <bool>[];
      final subscription = checker.onAccessRisk.listen(
        (report) => seen.add(identical(report, checker.accessRisk)),
      );
      await checker.checkAccessRisk();
      await pumpEventQueue();
      expect(seen, [true]);
      await subscription.cancel();
    });
  });

  test('the handler tells its callbacks, also later ones', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method != 'requestIntegrityProof') return null;
      return {'type': 'playIntegrity', 'token': 't'};
    });
    addTearDown(() {
      messenger.setMockMethodCallHandler(channel, null);
      debugDefaultTargetPlatformOverride = null;
    });
    final handler = AppSecurityHandler.withPlatform(MethodChannelSecurity());
    final config = SecurityConfig(
      threats: const {},
      serverVerification: ServerVerification(
        challenge: () async => '0123456789abcdef',
        verify: (_) async => _verdict(['UNKNOWN_CONTROLLING']),
        androidCloudProjectNumber: 1,
      ),
    );
    final called = <String>[];
    SecurityCallbacks callbacks(String name) =>
        SecurityCallbacks(onDeviceControlRisk: (_) => called.add(name));

    await handler.initialize(config: config, callbacks: callbacks('first'));
    await pumpEventQueue();
    expect(called, isEmpty);
    final report = await handler.checkAccessRisk();
    await pumpEventQueue();
    expect(report.stateOf(controlling), SignalState.found);
    expect(handler.accessRisk, report);
    expect(called, ['first']);

    await handler.initialize(config: config, callbacks: callbacks('second'));
    await pumpEventQueue();
    expect(called, ['first', 'second']);
    handler.attachListener(callbacks('third'));
    await pumpEventQueue();
    expect(called, ['first', 'second', 'third']);
    await handler.stopMonitoring();

    final silent = await handler.initialize(
      config: SecurityConfig(threats: const {}),
      callbacks: callbacks('never'),
    );
    expect(silent.problems.join(), contains('serverVerification'));
    await handler.stopMonitoring();
  });

  test('each risk has its own callback, once until it is gone', () async {
    final reports = StreamController<AccessRiskReport>.broadcast();
    var current = const AccessRiskReport.noAnswer();
    final called = <String>[];
    SecurityCallbacks callbacks() {
      void add(AccessRiskReport report) => called.add('control');
      return SecurityCallbacks(
        // The same function for two of them must not hide one.
        onDeviceControlRisk: add,
        onScreenCaptureRisk: add,
        onOverlayRisk: (_) => called.add('overlay'),
        onPlayProtectRisk: (_) => called.add('play'),
        onThreatDetected: (_) => called.add('threat'),
      );
    }

    final monitoring = SecurityMonitoring(
      eventsOf: (_) => const Stream.empty(),
      threats: () => const {},
      callbacks: callbacks(),
      scan: () => null,
      rejected: const Stream.empty(),
      risks: reports.stream,
      risk: () => current,
      onDone: () {},
    )..start();
    Future<List<String>> send(AccessRiskReport report) async {
      called.clear();
      reports.add(current = report);
      await pumpEventQueue();
      return List.of(called);
    }

    AccessRiskReport report(List<String> apps, {String? playProtect}) =>
        AccessRiskReport.of(
          _verdict(apps, playProtect: playProtect),
          DateTime(2026),
        );

    final both = report(['KNOWN_CONTROLLING', 'UNKNOWN_CAPTURING']);
    expect(await send(both), ['control', 'control']);
    expect(await send(both), isEmpty);
    expect(await send(both.outdated()), isEmpty);
    expect(await send(both), isEmpty, reason: 'an old report is not gone');
    expect(await send(report(['KNOWN_INSTALLED'])), isEmpty);
    expect(await send(both), ['control', 'control'], reason: 'it came back');
    expect(await send(report([], playProtect: 'POSSIBLE_RISK')), isEmpty);
    expect(await send(report(['UNKNOWN_OVERLAYS'], playProtect: 'HIGH_RISK')), [
      'overlay',
      'play',
    ]);

    called.clear();
    monitoring.attach(callbacks());
    await pumpEventQueue();
    expect(called, ['overlay', 'play'], reason: 'new callbacks get them too');
    await monitoring.stop();
    expect(await send(both), isEmpty);
    expect(reports.hasListener, isFalse);
  });
}
