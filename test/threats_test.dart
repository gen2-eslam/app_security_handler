import 'dart:async';

import 'package:app_security_handler/app_security_handler.dart';
import 'package:app_security_handler/src/platform/method_channel_security.dart';
import 'package:app_security_handler/src/threat_checker.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

final _hash = 'A' * 43 + '=';

void main() {
  final binding = TestWidgetsFlutterBinding.ensureInitialized();
  final messenger = binding.defaultBinaryMessenger;
  const channel = MethodChannel('app_security_handler');

  late AppSecurityHandler handler;
  late List<MethodCall> calls;
  late Object? Function(MethodCall call) answer;

  setUp(() {
    handler = AppSecurityHandler.withPlatform(MethodChannelSecurity());
    calls = [];
    answer = (_) => {'state': 'inactive', 'details': <String>[]};
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      return answer(call);
    });
  });

  tearDown(() {
    messenger.setMockMethodCallHandler(channel, null);
    debugDefaultTargetPlatformOverride = null;
  });

  test('sends the name and the configuration', () async {
    handler.configure(
      SecurityConfig(
        androidPackageName: 'com.app',
        androidCertificateHashes: [_hash],
        iosTeamId: 'A1B2C3D4E5',
        minimumAndroidSecurityPatch: DateTime(2026, 1, 5),
      ),
    );
    answer = (_) => {
      'state': 'active',
      'details': ['certificate:x'],
    };
    expect(
      await handler.checkThreat(SecurityThreat.appIntegrity),
      const ThreatStatus(ThreatState.detected, details: ['certificate:x']),
    );
    expect(calls.single.method, 'checkThreat');
    expect(calls.single.arguments, {
      'id': 'appIntegrity',
      'config': {
        'androidPackageName': 'com.app',
        'androidCertificateHashes': [_hash],
        'androidStores': <String>[],
        'iosBundleIds': <String>[],
        'iosTeamId': 'A1B2C3D4E5',
        'trustedAccessibilityApps': <String>[],
        'minimumAndroidSdk': null,
        'minimumAndroidSecurityPatch': '2026-01-05',
        'minimumIosVersion': null,
        'trustedKeyboards': <String>[],
        'acceptedSettings': <String>[],
        'trustedAndroidBootKeys': <String>[],
        'acceptCustomAndroidSystem': false,
      },
    });
  });

  test('is unknown when the native side fails or says something new', () async {
    answer = (_) => throw PlatformException(code: 'x');
    final failed = await handler.checkThreat(SecurityThreat.root);
    expect(failed.state, ThreatState.unknown);
    answer = (_) => {'state': 'new'};
    final odd = await handler.checkThreat(SecurityThreat.root);
    expect(odd.state, ThreatState.unknown);
  });

  test('an answer that is not a map is unknown, and hides no other', () async {
    for (final wrong in <Object>['text', 1, <Object>[]]) {
      answer = (call) {
        final arguments = call.arguments;
        return arguments is Map && arguments['id'] == 'root'
            ? {'state': 'active', 'details': <String>[]}
            : wrong;
      };
      final results = await handler.checkAllThreats();
      expect(results[SecurityThreat.root]!.state, ThreatState.detected);
      for (final threat in [
        SecurityThreat.hooks,
        SecurityThreat.vpn,
        SecurityThreat.passcodeNotSet,
        SecurityThreat.devMode,
      ]) {
        expect(results[threat]!.state, ThreatState.unknown, reason: '$threat');
      }
    }
  });

  test('checks every threat', () async {
    final all = await handler.checkAllThreats();
    expect(
      all.keys,
      SecurityThreat.standard.difference({
        SecurityThreat.screenshot,
        SecurityThreat.screenRecording,
        SecurityThreat.ongoingCall,
      }),
    );
    expect(all[SecurityThreat.root]!.state, ThreatState.notDetected);
  });

  test('follows one threat and checks again on resume', () async {
    final states = <ThreatState>[];
    final subscription = handler
        .onThreat(SecurityThreat.hooks)
        .listen((status) => states.add(status.state));
    await pumpEventQueue();
    answer = (_) => {'state': 'active'};
    for (final state in [
      AppLifecycleState.inactive,
      AppLifecycleState.resumed,
    ]) {
      binding.handleAppLifecycleStateChanged(state);
    }
    await pumpEventQueue();
    expect(states, [ThreatState.notDetected, ThreatState.detected]);
    await subscription.cancel();
  });

  group('checking again on resume', () {
    void leaveAndReturn() {
      for (final state in [
        AppLifecycleState.inactive,
        AppLifecycleState.resumed,
      ]) {
        binding.handleAppLifecycleStateChanged(state);
      }
    }

    test(
      'an older check that finishes late does not replace a newer one',
      () async {
        final requests = <Completer<DateTime>>[];
        handler.configure(
          SecurityConfig(
            trustedTime: () {
              requests.add(Completer());
              return requests.last.future;
            },
          ),
        );
        final states = <ThreatState>[];
        final subscription = handler
            .onThreat(SecurityThreat.timeSpoofing)
            .listen((status) => states.add(status.state));
        leaveAndReturn();
        requests[1].complete(DateTime.now().add(const Duration(hours: 1)));
        await pumpEventQueue();
        requests[0].complete(DateTime.now());
        await pumpEventQueue();
        expect(states, [ThreatState.detected]);
        await subscription.cancel();
      },
    );

    test('a wrong clock is reported once while it stays wrong', () async {
      var offset = const Duration(hours: 1);
      handler.configure(
        SecurityConfig(trustedTime: () async => DateTime.now().add(offset)),
      );
      final states = <ThreatState>[];
      final subscription = handler
          .onThreat(SecurityThreat.timeSpoofing)
          .listen((status) => states.add(status.state));
      await pumpEventQueue();
      offset += const Duration(seconds: 2);
      leaveAndReturn();
      await pumpEventQueue();
      expect(states, [ThreatState.detected]);
      offset = Duration.zero;
      leaveAndReturn();
      await pumpEventQueue();
      expect(states, [ThreatState.detected, ThreatState.notDetected]);
      await subscription.cancel();
    });
  });

  group('trusted time', () {
    Future<ThreatStatus> check(Future<DateTime> Function() trustedTime) {
      handler.configure(SecurityConfig(trustedTime: trustedTime));
      return handler.checkThreat(SecurityThreat.timeSpoofing);
    }

    DateTime shifted(Duration by) => DateTime.now().toUtc().add(by);

    test('decides without asking the native side', () async {
      final near = await check(() async => shifted(const Duration(minutes: 4)));
      expect(near.state, ThreatState.notDetected);
      for (final minutes in [-6, 6]) {
        final far = await check(
          () async => shifted(Duration(minutes: minutes)),
        );
        expect(far.state, ThreatState.detected);
      }
      expect(calls, isEmpty);
    });

    test('is unknown when it cannot be read', () async {
      final status = await check(() async => throw Exception('offline'));
      expect(status.state, ThreatState.unknown);
    });
  });

  test('obfuscation needs both Dart and the native code', () {
    ThreatState combine(
      ThreatState native, {
      required bool dart,
      List<String> details = const [],
    }) => ThreatChecker.withDartObfuscation(
      ThreatStatus(native, details: details),
      isObfuscated: dart,
    ).state;
    const found = ThreatState.detected;
    const clean = ThreatState.notDetected;
    expect(combine(clean, dart: true), clean);
    // iOS has no native check. Any other missing answer is no good one.
    expect(
      combine(ThreatState.unknown, dart: true, details: ['notSupported']),
      clean,
    );
    expect(combine(ThreatState.unknown, dart: true), ThreatState.unknown);
    expect(combine(found, dart: true), found);
    expect(combine(clean, dart: false), found);
    expect(combine(ThreatState.unknown, dart: false), found);
  });

  test('tests are not obfuscated', () async {
    final status = await handler.checkThreat(SecurityThreat.obfuscationIssues);
    expect(status.details, ['dart']);
  });

  test('refuses values that cannot match', () {
    expect(
      () => SecurityConfig(androidCertificateHashes: ['AA:BB']),
      throwsArgumentError,
    );
    expect(() => SecurityConfig(iosTeamId: 'short'), throwsArgumentError);
    for (final key in ['', 'ab' * 31, 'zz' * 32, _hash]) {
      expect(
        () => SecurityConfig(trustedAndroidBootKeys: [key]),
        throwsArgumentError,
        reason: key,
      );
    }
    SecurityConfig(trustedAndroidBootKeys: ['aB' * 32]);
  });

  test('reads a malware scan', () async {
    answer = (_) => {
      'sawAllApps': false,
      'apps': [
        {
          'packageName': 'com.bad',
          'name': 'Bad',
          'version': '1',
          'installer': null,
          'reasons': ['blockedHash', 'grantedPermissions', 'signals'],
          'signals': ['accessibility', 'overlay'],
        },
      ],
    };
    final scan = await handler.scanForMalware(
      const MalwareRules(
        blockedHashes: {'ABC'},
        grantedPermissions: [
          {'sms'},
        ],
        signals: MalwareRules.bankingTrojanSignals,
      ),
    );
    expect(scan.sawAllApps, isFalse);
    expect(scan.apps.single.packageName, 'com.bad');
    expect(scan.apps.single.reasons, {
      MalwareReason.blockedHash,
      MalwareReason.grantedPermissions,
      MalwareReason.signals,
    });
    expect(scan.apps.single.signals, {
      MalwareSignal.accessibility,
      MalwareSignal.overlay,
    });
    final sent = calls.single.arguments as Map;
    expect(sent['blockedHashes'], ['abc']);
    expect(sent['grantedPermissions'], [
      ['sms'],
    ]);
    expect((sent['signals'] as List).first, ['accessibility', 'overlay']);
  });

  test('Android-only features do not reach iOS', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
    await expectLater(
      handler.scanForMalware(const MalwareRules()),
      throwsUnsupportedError,
    );
    for (var i = 0; i < 2; i++) {
      await expectLater(
        handler.onOngoingCall,
        emitsError(isA<UnsupportedError>()),
      );
    }
    expect(calls, isEmpty);
  });

  test('reports calls', () async {
    const events = EventChannel('app_security_handler/ongoingCall');
    messenger.setMockStreamHandler(
      events,
      MockStreamHandler.inline(
        onListen: (_, sink) => sink
          ..success('ongoing')
          ..success('stopped'),
      ),
    );
    addTearDown(() => messenger.setMockStreamHandler(events, null));
    await expectLater(
      handler.onOngoingCall,
      emitsInOrder([CallState.ongoing, CallState.stopped]),
    );
  });

  test('keeps its own copy of every list', () {
    final hashes = <String>[];
    final ids = ['com.app'];
    final threats = {SecurityThreat.root};
    final config = SecurityConfig(
      androidCertificateHashes: hashes,
      iosBundleIds: ids,
      threats: threats,
    );
    ids.add('com.evil');
    threats.clear();
    expect(config.iosBundleIds, ['com.app']);
    expect(config.threats, {SecurityThreat.root});
    expect(() => config.iosBundleIds.add('x'), throwsUnsupportedError);
    expect(
      () => config.androidCertificateHashes.add('x'),
      throwsUnsupportedError,
    );
    expect(() => config.threats!.clear(), throwsUnsupportedError);
  });

  test('tells about values that cannot be wanted', () {
    expect(SecurityConfig(androidPackageName: 'com.app').problems, isEmpty);
    expect(
      SecurityConfig(
        androidPackageName: ' ',
        iosBundleIds: const [''],
        minimumAndroidSdk: 21,
      ).problems,
      [
        contains('androidPackageName'),
        contains('iosBundleIds'),
        contains('minimumAndroidSdk'),
      ],
    );
    expect(SecurityConfig(threats: const {}).problems, hasLength(1));
    expect(
      SecurityConfig(threats: const {SecurityThreat.outdatedSystem})
          .problems
          .single,
      contains('outdatedSystem needs'),
    );
  });
}
