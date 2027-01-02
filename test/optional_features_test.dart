import 'dart:async';

import 'package:app_security_handler/app_security_handler.dart';
import 'package:app_security_handler/src/platform/method_channel_security.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  final binding = TestWidgetsFlutterBinding.ensureInitialized();
  final messenger = binding.defaultBinaryMessenger;
  const channel = MethodChannel('app_security_handler');

  late AppSecurityHandler handler;
  late List<MethodCall> calls;
  late Map<String, String> states;
  late Set<String> stuck;
  late Object? Function(MethodCall call) answer;

  setUp(() {
    handler = AppSecurityHandler.withPlatform(MethodChannelSecurity());
    calls = [];
    states = {};
    stuck = {};
    answer = (_) => true;
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      if (call.method == 'check') {
        return {'state': 'inactive', 'details': <String>[]};
      }
      if (call.method != 'checkThreat') return answer(call);
      final id = (call.arguments as Map)['id'];
      if (stuck.contains(id)) return Completer<Object?>().future;
      return {'state': states[id] ?? 'inactive', 'details': <String>[]};
    });
  });

  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  int checksOf(String id) => calls
      .where((c) => c.method == 'checkThreat' && c.arguments['id'] == id)
      .length;

  void leave() => [
    AppLifecycleState.inactive,
    AppLifecycleState.hidden,
    AppLifecycleState.paused,
  ].forEach(binding.handleAppLifecycleStateChanged);

  void comeBack() => [
    AppLifecycleState.hidden,
    AppLifecycleState.inactive,
    AppLifecycleState.resumed,
  ].forEach(binding.handleAppLifecycleStateChanged);

  group('SecurityConfig', () {
    test('the optional checks do not run until they are chosen', () async {
      final standard = await handler.checkAllThreats();
      const optional = {
        SecurityThreat.deviceBinding,
        SecurityThreat.deviceIdChanged,
        SecurityThreat.obfuscationIssues,
        SecurityThreat.untrustedAccessibility,
        SecurityThreat.biometricsChanged,
        SecurityThreat.outdatedSystem,
        SecurityThreat.insecureSettings,
        SecurityThreat.trafficInterception,
        SecurityThreat.untrustedKeyboard,
        SecurityThreat.memoryTampering,
      };
      expect(standard.keys.toSet().intersection(optional), isEmpty);
      expect({
        ...SecurityThreat.standard,
        ...optional,
      }, SecurityThreat.values.toSet());

      handler.configure(
        SecurityConfig(threats: {SecurityThreat.root, ...optional}),
      );
      final chosen = await handler.checkAllThreats();
      expect(chosen.keys, {SecurityThreat.root, ...optional});
    });

    test('a trusted app can have the hash of its certificate', () {
      final hash = '${'A' * 43}=';
      final config = SecurityConfig(
        trustedKeyboards: ['com.a', 'com.b:$hash'],
        trustedAccessibilityApps: ['com.c:$hash'],
      ).toMap();
      expect(config['trustedKeyboards'], ['com.a', 'com.b:$hash']);
      expect(config['trustedAccessibilityApps'], ['com.c:$hash']);
      for (final wrong in ['com.a:', 'com.a:abc', 'com.a:${'a' * 64}']) {
        expect(
          () => SecurityConfig(trustedKeyboards: [wrong]),
          throwsArgumentError,
          reason: wrong,
        );
        expect(
          () => SecurityConfig(trustedAccessibilityApps: [wrong]),
          throwsArgumentError,
          reason: wrong,
        );
      }
    });

    test('refuses a version or an interval that cannot work', () {
      for (final version in ['', '17.', 'iOS 17', '1.2.3.4']) {
        expect(
          () => SecurityConfig(minimumIosVersion: version),
          throwsArgumentError,
        );
      }
      SecurityConfig(minimumIosVersion: '17.4.1');
      expect(
        () => SecurityConfig(recheckInterval: Duration.zero),
        throwsArgumentError,
      );
    });
  });

  group('recheckInterval', () {
    testWidgets('repeats every 30 seconds by default', (tester) async {
      Future<void> expectRepeats() async {
        final before = checksOf('hooks');
        final subscription = handler
            .onThreat(SecurityThreat.hooks)
            .listen((_) {});
        await tester.pump(const Duration(seconds: 29));
        expect(checksOf('hooks'), before + 1);
        await tester.pump(const Duration(seconds: 1));
        expect(checksOf('hooks'), before + 2);
        unawaited(subscription.cancel());
      }

      // Also in an app that never calls configure.
      await expectRepeats();
      handler.configure(SecurityConfig());
      await expectRepeats();
    });

    testWidgets('goes on after an answer that never came', (tester) async {
      final seen = <ThreatStatus>[];
      stuck = {'hooks'};
      final subscription = handler
          .onThreat(SecurityThreat.hooks)
          .listen(seen.add);
      await tester.pump(const Duration(seconds: 29));
      expect(seen, isEmpty);
      await tester.pump(const Duration(seconds: 1));
      expect(seen.single.state, ThreatState.unknown);
      expect(seen.single.details, ['timeout']);

      stuck = {};
      states['hooks'] = 'active';
      await tester.pump(const Duration(seconds: 30));
      await tester.pump();
      expect(seen.last.state, ThreatState.detected);
      unawaited(subscription.cancel());
    });

    testWidgets('a trusted time that never comes is unknown', (tester) async {
      handler.configure(
        SecurityConfig(trustedTime: () => Completer<DateTime>().future),
      );
      ThreatStatus? status;
      unawaited(
        handler
            .checkThreat(SecurityThreat.timeSpoofing)
            .then((value) => status = value),
      );
      await tester.pump(const Duration(seconds: 30));
      expect(status?.details, ['timeout']);
    });

    testWidgets('never repeats when it is null', (tester) async {
      handler.configure(SecurityConfig(recheckInterval: null));
      final subscription = handler
          .onThreat(SecurityThreat.hooks)
          .listen((_) {});
      await tester.pump(const Duration(hours: 1));
      expect(checksOf('hooks'), 1);
      unawaited(subscription.cancel());
    });

    testWidgets('repeats only in the foreground and while someone listens', (
      tester,
    ) async {
      handler.configure(
        SecurityConfig(recheckInterval: const Duration(seconds: 10)),
      );
      final seen = <ThreatState>[];
      final subscriptions = [
        handler.onThreat(SecurityThreat.hooks).listen((s) => seen.add(s.state)),
        handler.onThreat(SecurityThreat.bootloader).listen((_) {}),
      ];
      await tester.pump();
      states['hooks'] = 'active';
      await tester.pump(const Duration(seconds: 10));
      await tester.pump();
      expect(seen, [ThreatState.notDetected, ThreatState.detected]);
      expect(checksOf('bootloader'), 1);

      leave();
      final before = checksOf('hooks');
      await tester.pump(const Duration(minutes: 1));
      expect(checksOf('hooks'), before);
      comeBack();
      await tester.pump(const Duration(seconds: 10));
      expect(checksOf('hooks'), before + 2);

      for (final each in subscriptions) {
        unawaited(each.cancel());
      }
      final last = checksOf('hooks');
      await tester.pump(const Duration(minutes: 1));
      expect(checksOf('hooks'), last);
    });
  });

  group('copySensitive', () {
    int clears() => calls.where((c) => c.method == 'clearSensitive').length;

    testWidgets('removes only the newest text, on time', (tester) async {
      await handler.copySensitive(
        'one',
        clearAfter: const Duration(seconds: 5),
      );
      await tester.pump(const Duration(seconds: 3));
      await handler.copySensitive(
        'two',
        clearAfter: const Duration(seconds: 5),
      );
      expect(calls.last.arguments, {'text': 'two', 'clearAfterMs': 5000});
      await tester.pump(const Duration(seconds: 4));
      expect(clears(), 0);
      await tester.pump(const Duration(seconds: 1));
      expect(clears(), 1);
      await tester.pump(const Duration(minutes: 5));
      expect(clears(), 1);
    });

    testWidgets('waits for the app when Android does not let it look', (
      tester,
    ) async {
      answer = (call) => call.method != 'clearSensitive';
      await handler.copySensitive('x', clearAfter: const Duration(seconds: 5));
      leave();
      await tester.pump(const Duration(seconds: 5));
      expect(clears(), 1);
      answer = (_) => true;
      comeBack();
      await tester.pump();
      expect(clears(), 2);
      leave();
      comeBack();
      await tester.pump();
      expect(clears(), 2);
    });

    testWidgets('a failed copy still removes the text before it', (
      tester,
    ) async {
      await handler.copySensitive(
        'one',
        clearAfter: const Duration(seconds: 5),
      );
      answer = (call) => call.method == 'copySensitive'
          ? throw PlatformException(code: 'x')
          : true;
      await expectLater(
        handler.copySensitive('two', clearAfter: const Duration(seconds: 5)),
        throwsA(isA<PlatformException>()),
      );
      await tester.pump(const Duration(seconds: 5));
      expect(clears(), 1);
    });

    testWidgets('tries again after an error of the clipboard', (tester) async {
      answer = (call) => call.method == 'clearSensitive'
          ? throw PlatformException(code: 'x')
          : true;
      await handler.copySensitive('x', clearAfter: const Duration(seconds: 5));
      await tester.pump(const Duration(seconds: 5));
      answer = (_) => true;
      leave();
      comeBack();
      await tester.pump();
      expect(clears(), 2);
    });

    test('refuses a time that is not positive', () {
      expect(
        handler.copySensitive('x', clearAfter: Duration.zero),
        throwsArgumentError,
      );
      expect(calls, isEmpty);
    });
  });

  group('blocks', () {
    test('ask the platform', () async {
      expect(await handler.setObscuredTouchBlocking(enabled: true), isTrue);
      expect(await handler.setNativeWindowProtection(enabled: true), isTrue);
      expect(await handler.setAppSwitcherCover(enabled: true), isTrue);
      expect(calls.map((c) => c.method).toSet(), {'setProtection'});
      expect(calls.map((c) => c.arguments), [
        {'id': 'obscuredTouches', 'enabled': true},
        {'id': 'nativeWindows', 'enabled': true},
        {'id': 'appSwitcher', 'enabled': true},
      ]);
      answer = (_) => false;
      expect(await handler.setOverlayBlocking(enabled: true), isFalse);
    });

    test('say whether they are on', () async {
      final asked = <Object?>[];
      answer = (call) {
        asked.add(call.arguments);
        return call.arguments == 'iosScreenshots';
      };
      expect(await handler.isOverlayBlocked(), isFalse);
      expect(await handler.isScreenControlBlocked(), isFalse);
      expect(await handler.isScreenshotBlocked(), isTrue);
      expect(asked, [
        'overlays',
        'screenControl',
        'screenshots',
        'iosScreenshots',
      ]);
      await handler.trustCurrentDevice();
      expect(calls.last.method, 'trustCurrentDevice');
    });
  });

  group('SecurityReporting', () {
    ThreatEvent event(SecurityThreat threat, ThreatState state) =>
        ThreatEvent(threat, ThreatStatus(state, details: const ['app:com.x']));
    final root = event(SecurityThreat.root, ThreatState.detected);

    testWidgets('sends what was detected, together and without details', (
      tester,
    ) async {
      final sent = <List<SecurityReport>>[];
      final reporting = SecurityReporting(
        Stream.fromIterable([
          root,
          event(SecurityThreat.adb, ThreatState.notDetected),
          event(SecurityThreat.hooks, ThreatState.detected),
        ]),
        SecurityReporter(send: (reports) async => sent.add(reports)),
      );
      await tester.pump(const Duration(seconds: 2));
      expect(sent.single.map((r) => r.name), ['root', 'hooks']);
      expect(sent.single.first.toJson().keys, {
        'id',
        'time',
        'name',
        'state',
        'details',
      });
      expect(sent.single.first.details, isEmpty);
      expect(sent.single.first.id, isNot(sent.single.last.id));
      await tester.pump(const Duration(hours: 1));
      expect(sent, hasLength(1));
      unawaited(reporting.stop());
    });

    testWidgets('sends the same report again after a failure', (tester) async {
      final ids = <String>[];
      final failures = <Object>[];
      final reporting = SecurityReporting(
        Stream.value(root),
        SecurityReporter(
          includeDetails: true,
          send: (reports) async {
            expectSync(reports.single.details, ['app:com.x']);
            ids.add(reports.single.id);
            if (ids.length < 3) throw StateError('offline');
          },
          onFailure: failures.add,
        ),
      );
      await tester.pump();
      await tester.pump(const Duration(seconds: 2));
      expect(ids, hasLength(1));
      await tester.pump(const Duration(seconds: 5));
      expect(ids, hasLength(2));
      await tester.pump(const Duration(seconds: 30));
      expect(ids, hasLength(3));
      expect(ids.toSet(), hasLength(1));
      expect(failures, hasLength(2));
      await tester.pump(const Duration(hours: 1));
      expect(ids, hasLength(3));
      unawaited(reporting.stop());
    });

    testWidgets('drops the oldest when full, and everything on stop', (
      tester,
    ) async {
      final sent = <String>[];
      SecurityReporting start() => SecurityReporting(
        Stream.fromIterable([
          root,
          event(SecurityThreat.hooks, ThreatState.detected),
        ]),
        SecurityReporter(
          maxQueued: 1,
          send: (reports) async => sent.addAll(reports.map((r) => r.name)),
        ),
      );
      final first = start();
      await tester.pump(const Duration(seconds: 2));
      expect(sent, ['hooks']);
      unawaited(first.stop());

      final second = start();
      await tester.pump(const Duration(seconds: 1));
      unawaited(second.stop());
      await tester.pump(const Duration(hours: 1));
      expect(sent, ['hooks']);
    });
  });

  group('SecurityReporting, when things go wrong', () {
    ThreatEvent found(
      SecurityThreat threat, [
      ThreatSource source = ThreatSource.local,
    ]) =>
        ThreatEvent(threat, ThreatStatus(ThreatState.detected, source: source));

    testWidgets('a send that never ends fails, and keeps its report', (
      tester,
    ) async {
      final events = StreamController<SecurityEvent>();
      final sent = <List<String>>[];
      final ids = <String>{};
      final failures = <Object>[];
      final reporting = SecurityReporting(
        events.stream,
        SecurityReporter(
          onFailure: failures.add,
          send: (reports) {
            sent.add([for (final report in reports) report.name]);
            ids.add(reports.first.id);
            return sent.length == 1 ? Completer<void>().future : Future.value();
          },
        ),
      );
      events.add(found(SecurityThreat.root));
      await tester.pump(const Duration(seconds: 2));
      // Found while the first one is on its way: no second send at the same time.
      events.add(found(SecurityThreat.hooks));
      await tester.pump(const Duration(seconds: 20));
      expect(sent, hasLength(1));
      await tester.pump(const Duration(seconds: 10));
      expect(failures.single, isA<TimeoutException>());
      await tester.pump(const Duration(seconds: 5));
      expect(sent, [
        ['root'],
        ['root', 'hooks'],
      ]);
      expect(ids, hasLength(1));
      unawaited(reporting.stop());
      unawaited(events.close());
    });

    testWidgets('what is found during a send is sent after it', (tester) async {
      final events = StreamController<SecurityEvent>();
      final sent = <List<String>>[];
      final sending = Completer<void>();
      final reporting = SecurityReporting(
        events.stream,
        SecurityReporter(
          send: (reports) {
            sent.add([for (final report in reports) report.name]);
            return sent.length == 1 ? sending.future : Future.value();
          },
        ),
      );
      events.add(found(SecurityThreat.root));
      await tester.pump(const Duration(seconds: 2));
      events.add(found(SecurityThreat.hooks));
      await tester.pump();
      sending.complete();
      await tester.pump();
      await tester.pump(const Duration(seconds: 2));
      expect(sent, [
        ['root'],
        ['hooks'],
      ]);
      unawaited(reporting.stop());
      unawaited(events.close());
    });

    testWidgets('stop during a send sends nothing more', (tester) async {
      for (final fails in [false, true]) {
        final events = StreamController<SecurityEvent>();
        final sending = Completer<void>();
        final failures = <Object>[];
        var sends = 0;
        final reporting = SecurityReporting(
          events.stream,
          SecurityReporter(
            onFailure: failures.add,
            send: (_) {
              sends++;
              return sending.future;
            },
          ),
        );
        // A check that failed is no report, and no uncaught error.
        events.addError(StateError('check'));
        events.add(found(SecurityThreat.root));
        await tester.pump(const Duration(seconds: 2));
        events.add(found(SecurityThreat.hooks));
        await tester.pump();
        unawaited(reporting.stop());
        fails ? sending.completeError(StateError('x')) : sending.complete();
        await tester.pump(const Duration(hours: 1));
        expect(sends, 1);
        expect(failures, isEmpty);
        unawaited(events.close());
      }
    });

    testWidgets('says who decided, if not the device', (tester) async {
      final sent = <Map<String, Object?>>[];
      final reporting = SecurityReporting(
        Stream.fromIterable([
          found(SecurityThreat.hooks),
          found(SecurityThreat.root, ThreatSource.server),
          found(SecurityThreat.emulator, ThreatSource.fallback),
        ]),
        SecurityReporter(
          send: (reports) async => sent.addAll(reports.map((r) => r.toJson())),
        ),
      );
      await tester.pump(const Duration(seconds: 2));
      expect(sent.map((report) => report['source']), [
        null,
        'server',
        'fallback',
      ]);
      unawaited(reporting.stop());
      expect(
        () => SecurityReporter(send: (_) async {}, sendTimeout: Duration.zero),
        throwsArgumentError,
      );
    });
  });

  testWidgets('a system answer that never comes is unknown', (tester) async {
    messenger.setMockMethodCallHandler(
      channel,
      (_) => Completer<Object?>().future,
    );
    final results = <ThreatStatus>[];
    for (final threat in [
      SecurityThreat.vpn,
      SecurityThreat.passcodeNotSet,
      SecurityThreat.devMode,
    ]) {
      unawaited(handler.checkThreat(threat).then(results.add));
    }
    await tester.pump(const Duration(seconds: 30));
    const timeout = ThreatStatus(ThreatState.unknown, details: ['timeout']);
    expect(results, [timeout, timeout, timeout]);
  });

  group('SecurityMode', () {
    test('is production unless the app or the build says otherwise', () {
      expect(handler.mode, SecurityMode.production);
      expect(SecurityConfig().mode, SecurityMode.production);
      // Tests are a debug build.
      expect(SecurityMode.fromBuild, SecurityMode.testing);
    });

    test('testing blocks nothing, but can turn a block off', () async {
      final blocks = [
        handler.setScreenshotBlocking,
        handler.setScreenRecordingCover,
        handler.setOverlayBlocking,
        handler.setScreenControlBlocking,
        handler.setObscuredTouchBlocking,
        handler.setNativeWindowProtection,
        handler.setAppSwitcherCover,
        handler.setThirdPartyKeyboardBlocking,
      ];
      debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
      handler.configure(SecurityConfig(mode: SecurityMode.testing));
      final answers = [for (final block in blocks) await block(enabled: true)];
      final whileTesting = calls.length;
      await handler.setAppSwitcherCover(enabled: false);
      debugDefaultTargetPlatformOverride = null;
      expect(answers, everyElement(isFalse));
      expect(whileTesting, 0);
      expect(calls.single.arguments, {'id': 'appSwitcher', 'enabled': false});
    });

    testWidgets('testing reports threats, but the gate stays open', (
      tester,
    ) async {
      states['root'] = 'active';
      handler.configure(SecurityConfig(mode: SecurityMode.testing));
      await tester.pumpWidget(
        Directionality(
          textDirection: TextDirection.ltr,
          child: SecurityGate(
            security: handler,
            lockOn: const {SecurityThreat.root},
            lockedBuilder: (_, _) => const Text('locked'),
            onLocked: (_) => fail('locked'),
            child: const Text('app'),
          ),
        ),
      );
      await tester.pump();
      expect(find.text('app'), findsOneWidget);
      final root = await handler.checkThreat(SecurityThreat.root);
      expect(root.state, ThreatState.detected);
    });
  });

  group('SecurityGate', () {
    Widget gate(Set<SecurityThreat> lockOn) => Directionality(
      textDirection: TextDirection.ltr,
      child: SecurityGate(
        security: handler,
        lockOn: lockOn,
        lockedBuilder: (_, _) => const Text('locked'),
        child: const Text('app'),
      ),
    );

    testWidgets('follows a configuration that comes late', (tester) async {
      states['appIntegrity'] = 'unknown';
      await tester.pumpWidget(gate({SecurityThreat.appIntegrity}));
      await tester.pump();
      expect(find.text('app'), findsOneWidget);

      states['appIntegrity'] = 'active';
      handler.configure(SecurityConfig(androidPackageName: 'com.app'));
      await tester.pump();
      await tester.pump();
      expect(find.text('locked'), findsOneWidget);

      handler.configure(SecurityConfig(mode: SecurityMode.testing));
      await tester.pump();
      await tester.pump();
      expect(find.text('app'), findsOneWidget);
    });

    testWidgets('says what can never lock, also in testing', (tester) async {
      final messages = <String>[];
      final original = debugPrint;
      debugPrint = (message, {wrapWidth}) => messages.add(message!);
      final lockOn = {
        SecurityThreat.root,
        SecurityThreat.appIntegrity,
        SecurityThreat.outdatedSystem,
        SecurityThreat.screenshot,
      };
      handler.configure(SecurityConfig(mode: SecurityMode.testing));
      await tester.pumpWidget(gate(lockOn));
      final incomplete = [...messages];
      messages.clear();
      handler.configure(
        SecurityConfig(androidPackageName: 'com.app', minimumAndroidSdk: 30),
      );
      await tester.pump();
      await tester.pump();
      debugPrint = original;
      expect(incomplete, [
        contains('androidPackageName and androidCertificateHashes'),
        contains('minimumAndroidSdk or'),
        contains('ignores screenshot'),
      ]);
      expect(messages, [contains('ignores screenshot')]);
      expect(find.text('app'), findsOneWidget);
    });

    testWidgets(
      'hides the app while a threat is detected, and keeps its state',
      (tester) async {
        final locked = <Set<SecurityThreat>>[];
        var starts = 0;
        await tester.pumpWidget(
          Directionality(
            textDirection: TextDirection.ltr,
            child: SecurityGate(
              security: handler,
              lockOn: const {SecurityThreat.root},
              lockedBuilder: (_, threats) =>
                  Text('locked ${threats.single.name}'),
              onLocked: locked.add,
              child: _Counter(onStart: () => starts++),
            ),
          ),
        );
        await tester.pump();
        expect(find.text('app'), findsOneWidget);
        // It runs only the checks it needs.
        expect(calls, hasLength(1));

        Future<void> returnWith(String state) async {
          states['root'] = state;
          leave();
          comeBack();
          await tester.pump();
          await tester.pump();
        }

        await returnWith('active');
        expect(find.text('app'), findsNothing);
        expect(find.text('locked root'), findsOneWidget);
        expect(locked, [
          {SecurityThreat.root},
        ]);

        await returnWith('unknown');
        expect(find.text('locked root'), findsOneWidget);

        await returnWith('inactive');
        expect(find.text('app'), findsOneWidget);
        expect(find.text('locked root'), findsNothing);
        expect(starts, 1);
        expect(locked, hasLength(1));
      },
    );
  });
}

class _Counter extends StatefulWidget {
  const _Counter({required this.onStart});

  final VoidCallback onStart;

  @override
  State<_Counter> createState() => _CounterState();
}

class _CounterState extends State<_Counter> {
  @override
  void initState() {
    super.initState();
    widget.onStart();
  }

  @override
  Widget build(BuildContext context) => const Text('app');
}
