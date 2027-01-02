import 'dart:async';

import 'package:app_security_handler/app_security_handler.dart';
import 'package:app_security_handler/src/platform/method_channel_security.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

const _root = SecurityThreat.root;
const _hooks = SecurityThreat.hooks;

void main() {
  final binding = TestWidgetsFlutterBinding.ensureInitialized();
  final messenger = binding.defaultBinaryMessenger;
  const channel = MethodChannel('app_security_handler');

  late AppSecurityHandler handler;
  late Map<String, List<Completer<Object?>>> asked;
  late GateProgress progress;
  late int starts;

  setUp(() {
    handler = AppSecurityHandler.withPlatform(MethodChannelSecurity());
    asked = {};
    progress = const GateProgress();
    starts = 0;
    messenger.setMockMethodCallHandler(channel, (call) {
      if (call.method != 'checkThreat') return null;
      final id = (call.arguments as Map)['id'] as String;
      final answer = Completer<Object?>();
      (asked[id] ??= []).add(answer);
      return answer.future;
    });
  });

  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  /// A check without an answer keeps its own timer for 30 seconds.
  void testGate(String name, Future<void> Function(WidgetTester) body) =>
      testWidgets(name, (tester) async {
        await body(tester);
        await tester.pumpWidget(const SizedBox());
        await tester.pump(const Duration(seconds: 30));
      });

  Widget gate(
    Set<SecurityThreat> lockOn, {
    Set<SecurityThreat> required = const {},
    ContinuousVerification? continuous,
    bool verifies = true,
    void Function(Set<SecurityThreat>)? onLocked,
    Widget? child,
  }) => Directionality(
    textDirection: TextDirection.ltr,
    child: SecurityGate(
      security: handler,
      lockOn: lockOn,
      onLocked: onLocked,
      lockedBuilder: (_, threats) =>
          Text('locked ${threats.map((t) => t.name).join(',')}'),
      verification: verifies
          ? GateVerification(
              required: required,
              continuous: continuous,
              builder: (_, value) {
                progress = value;
                return const Text('wait');
              },
            )
          : null,
      child: child ?? _App(onStart: () => starts++),
    ),
  );

  Future<void> settle(WidgetTester tester) async {
    for (var i = 0; i < 4; i++) {
      await tester.pump();
    }
  }

  Future<void> say(
    WidgetTester tester,
    SecurityThreat threat,
    String state, {
    int call = 0,
    List<String> details = const [],
  }) async {
    asked[threat.name]![call].complete({'state': state, 'details': details});
    await settle(tester);
  }

  void leaveAndReturn() => [
    AppLifecycleState.inactive,
    AppLifecycleState.hidden,
    AppLifecycleState.inactive,
    AppLifecycleState.resumed,
  ].forEach(binding.handleAppLifecycleStateChanged);

  group('without verification', () {
    testGate('shows the app at once', (tester) async {
      await tester.pumpWidget(gate({_root}, verifies: false));
      expect(find.text('app'), findsOneWidget);
      expect(starts, 1);
    });

    testGate('opens only when every threat is gone', (tester) async {
      await tester.pumpWidget(gate({_root, _hooks}, verifies: false));
      await say(tester, _root, 'active');
      await say(tester, _hooks, 'active');
      expect(find.text('locked root,hooks'), findsOneWidget);
      leaveAndReturn();
      await tester.pump();
      await say(tester, _root, 'inactive', call: 1);
      expect(find.text('locked hooks'), findsOneWidget);
      await say(tester, _hooks, 'inactive', call: 1);
      expect(find.text('app'), findsOneWidget);
      expect(starts, 1);
    });

    testGate('follows a change of what locks', (tester) async {
      await tester.pumpWidget(gate({_root}, verifies: false));
      await say(tester, _root, 'active');
      expect(find.text('locked root'), findsOneWidget);
      await tester.pumpWidget(gate({_hooks}, verifies: false));
      await tester.pump();
      expect(find.text('app'), findsOneWidget);
      await say(tester, _hooks, 'active');
      expect(find.text('locked hooks'), findsOneWidget);
    });

    testGate('an error of a check is not a lock, and not uncaught', (
      tester,
    ) async {
      await tester.pumpWidget(gate({_root}, verifies: false));
      asked['root']!.single.completeError(MissingPluginException());
      await settle(tester);
      expect(find.text('app'), findsOneWidget);
    });

    testGate('a locked app has no focus and no animations', (tester) async {
      final focus = FocusNode();
      addTearDown(focus.dispose);
      late bool ticks;
      final child = Focus(
        focusNode: focus,
        child: Builder(
          builder: (context) {
            ticks = TickerMode.valuesOf(context).enabled;
            return const Text('app');
          },
        ),
      );
      await tester.pumpWidget(gate({_root}, verifies: false, child: child));
      focus.requestFocus();
      await tester.pump();
      expect((focus.hasFocus, ticks), (true, true));
      await say(tester, _root, 'active');
      expect((focus.hasFocus, ticks), (false, false));
    });
  });

  group('with verification', () {
    testGate('builds the app after the first answers', (tester) async {
      await tester.pumpWidget(gate({_root, _hooks}));
      await say(tester, _root, 'inactive');
      expect(find.text('wait'), findsOneWidget);
      expect(starts, 0);
      expect(progress.retry, isNull);
      await say(tester, _hooks, 'unknown');
      expect(find.text('app'), findsOneWidget);
      expect(starts, 1);
      expect(asked['root'], hasLength(1));
      // It never comes back.
      leaveAndReturn();
      await tester.pump(const Duration(minutes: 1));
      expect(find.text('wait'), findsNothing);
      expect(starts, 1);
    });

    testGate('opens after the timeout, and still locks later', (tester) async {
      await tester.pumpWidget(gate({_root}));
      await tester.pump(const Duration(seconds: 9));
      expect(starts, 0);
      await tester.pump(const Duration(seconds: 1));
      expect(starts, 1);
      await say(tester, _root, 'active');
      expect(find.text('locked root'), findsOneWidget);
    });

    testGate('locks at once, and builds the app when it may', (tester) async {
      final locked = <Set<SecurityThreat>>[];
      await tester.pumpWidget(gate({_root, _hooks}, onLocked: locked.add));
      await say(tester, _root, 'active');
      expect(find.text('locked root'), findsOneWidget);
      await say(tester, _hooks, 'inactive');
      await tester.pump(const Duration(seconds: 10));
      expect(starts, 0);
      expect(locked, [
        {_root},
      ]);
      leaveAndReturn();
      await tester.pump();
      await say(tester, _root, 'inactive', call: 1);
      expect(find.text('app'), findsOneWidget);
      expect(starts, 1);
    });

    testGate('a required answer can be asked for again', (tester) async {
      await tester.pumpWidget(gate({_root, _hooks}, required: {_root}));
      await say(tester, _hooks, 'unknown');
      await say(tester, _root, 'unknown');
      expect(starts, 0);
      expect(progress.unavailable, {_root});
      for (var call = 1; call < 3; call++) {
        final retry = progress.retry!..call();
        await tester.pump();
        expect(progress.retry, isNull);
        // A second tap does nothing.
        retry();
        await tester.pump();
        expect(asked['root'], hasLength(call + 1));
        await say(
          tester,
          _root,
          call == 1 ? 'unknown' : 'inactive',
          call: call,
        );
      }
      expect(starts, 1);
      expect(asked['hooks'], hasLength(1));
    });

    testGate('a required answer that does not come keeps it closed', (
      tester,
    ) async {
      await tester.pumpWidget(gate({_root}, required: {_root}));
      await tester.pump(const Duration(seconds: 10));
      expect(progress.unavailable, {_root});
      progress.retry!();
      await tester.pump();
      // An attempt that is over only counts if it finds something.
      await tester.pump(const Duration(seconds: 10));
      progress.retry!();
      await tester.pump();
      await say(tester, _root, 'inactive', call: 1);
      expect(starts, 0);
      await say(tester, _root, 'active', call: 2);
      expect(find.text('locked root'), findsOneWidget);
    });

    testGate('a required answer without your server is not enough', (
      tester,
    ) async {
      debugDefaultTargetPlatformOverride = TargetPlatform.android;
      // Null is a server that cannot be reached.
      ServerVerdict? verdict;
      handler.configure(
        SecurityConfig(
          serverVerification: ServerVerification(
            androidCloudProjectNumber: 1,
            challenge: () async => '0123456789abcdef',
            verify: (_) async => verdict ?? (throw Exception('offline')),
          ),
        ),
      );
      messenger.setMockMethodCallHandler(
        channel,
        (call) async => switch (call.method) {
          'checkThreat' => {'state': 'inactive'},
          'requestIntegrityProof' => {'type': 'playIntegrity', 'token': 't'},
          _ => null,
        },
      );
      Future<void> retry() async {
        progress.retry!();
        await settle(tester);
        await settle(tester);
      }

      await tester.pumpWidget(gate({_root, _hooks}, required: {_root, _hooks}));
      await settle(tester);
      await settle(tester);
      expect(starts, 0);
      // The server never judges hooks.
      expect(progress.unavailable, {_root});
      verdict = const ServerVerdict();
      await retry();
      expect(progress.unavailable, {_root});
      // It said nothing about root.
      verdict = const ServerVerdict(isAppGenuine: true);
      await retry();
      expect(progress.unavailable, {_root});
      verdict = const ServerVerdict(isDeviceGenuine: true);
      await retry();
      expect(starts, 1);

      // Without `required`, the app opens as before.
      await tester.pumpWidget(const SizedBox());
      verdict = null;
      handler.configure(
        SecurityConfig(
          serverVerification: ServerVerification(
            androidCloudProjectNumber: 1,
            challenge: () async => throw Exception('offline'),
            verify: (_) async => const ServerVerdict(),
          ),
        ),
      );
      await tester.pumpWidget(gate({_root}));
      await settle(tester);
      await settle(tester);
      expect(starts, 2);
      debugDefaultTargetPlatformOverride = null;
    });

    testGate('blocking the network does not open a locked app', (tester) async {
      debugDefaultTargetPlatformOverride = TargetPlatform.android;
      // Null is a server that cannot be reached.
      ServerVerdict? verdict = const ServerVerdict(isDeviceGenuine: false);
      handler.configure(
        SecurityConfig(
          serverVerification: ServerVerification(
            androidCloudProjectNumber: 1,
            challenge: () async => '0123456789abcdef',
            verify: (_) async => verdict ?? (throw Exception('offline')),
            reuseFor: Duration.zero,
          ),
        ),
      );
      messenger.setMockMethodCallHandler(
        channel,
        (call) async => switch (call.method) {
          'checkThreat' => {'state': 'inactive'},
          'requestIntegrityProof' => {'type': 'playIntegrity', 'token': 't'},
          _ => null,
        },
      );
      await tester.pumpWidget(gate({_root}, verifies: false));
      await settle(tester);
      await settle(tester);
      expect(find.text('locked root'), findsOneWidget);
      verdict = null;
      leaveAndReturn();
      await settle(tester);
      await settle(tester);
      // Also the repeats.
      await tester.pump(const Duration(minutes: 1));
      await settle(tester);
      expect(find.text('locked root'), findsOneWidget);
      verdict = const ServerVerdict(isDeviceGenuine: true);
      leaveAndReturn();
      await settle(tester);
      await settle(tester);
      expect(find.text('app'), findsOneWidget);
      debugDefaultTargetPlatformOverride = null;
    });

    testGate('does not wait for what this platform does not have', (
      tester,
    ) async {
      messenger.setMockStreamHandler(
        const EventChannel('app_security_handler/ongoingCall'),
        MockStreamHandler.inline(onListen: (_, _) {}),
      );
      const call = SecurityThreat.ongoingCall;
      const wifi = SecurityThreat.unsecureWifi;
      const boot = SecurityThreat.bootloader;
      await tester.pumpWidget(gate({wifi, call}, required: {wifi, call}));
      await say(tester, wifi, 'unknown', details: ['notSupported']);
      expect(starts, 1);

      // Android has this one, so a device without an answer is not enough.
      await tester.pumpWidget(const SizedBox());
      await tester.pumpWidget(gate({boot}, required: {boot}));
      await say(tester, boot, 'unknown', details: ['notSupported']);
      expect(starts, 1);
      debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
      progress.retry!();
      await tester.pump();
      await say(tester, boot, 'unknown', call: 1, details: ['notSupported']);
      expect(starts, 2);
      debugDefaultTargetPlatformOverride = null;
    });

    testGate('opens at once in testing, and with nothing to check', (
      tester,
    ) async {
      await tester.pumpWidget(gate({}));
      expect(starts, 1);
      await tester.pumpWidget(const SizedBox());
      handler.configure(SecurityConfig(mode: SecurityMode.testing));
      await tester.pumpWidget(gate({_root}, required: {_root}));
      expect(starts, 2);
    });

    testWidgets('leaves no timer behind', (tester) async {
      await tester.pumpWidget(gate({_root}));
      await tester.pumpWidget(const SizedBox());
      // Only the check itself still waits.
      await say(tester, _root, 'inactive');
    });
  });

  group('continuous verification', () {
    final events = <String>[];
    setUp(events.clear);

    ContinuousVerification continuous(
      GateFailure whenLost, {
      Duration maxAge = const Duration(minutes: 10),
      Duration grace = const Duration(minutes: 1),
    }) => ContinuousVerification(
      whenLost: whenLost,
      maxAge: maxAge,
      grace: grace,
      retryEvery: const Duration(seconds: 20),
      onLost: (threats) => events.add('lost ${threats.single.name}'),
      onRestored: () => events.add('back'),
    );

    /// From now on each check of root gives this.
    Map<String, Object?> answer = const {};
    var checks = 0;
    void answerWith(String state, [List<String> details = const []]) =>
        answer = {'state': state, 'details': details};

    Future<void> open(
      WidgetTester tester,
      ContinuousVerification? value,
    ) async {
      // Only the gate asks again, and not the stream.
      handler.configure(SecurityConfig(recheckInterval: null));
      checks = 0;
      answerWith('inactive');
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method != 'checkThreat') return null;
        checks++;
        return answer;
      });
      await tester.pumpWidget(
        gate({_root}, required: {_root}, continuous: value),
      );
      await settle(tester);
      expect(find.text('app'), findsOneWidget);
      expect(starts, 1);
    }

    Future<void> wait(WidgetTester tester, Duration time) async {
      await tester.pump(time);
      await settle(tester);
    }

    testGate('is off by default', (tester) async {
      await open(tester, null);
      answerWith('unknown');
      await wait(tester, const Duration(hours: 5));
      expect(checks, 1);
      expect(find.text('app'), findsOneWidget);
    });

    testGate('asks again when an answer is old', (tester) async {
      await open(tester, continuous(GateFailure.close));
      await wait(tester, const Duration(minutes: 9));
      expect(checks, 1);
      await wait(tester, const Duration(minutes: 1));
      expect(checks, 2);
      await wait(tester, const Duration(minutes: 10));
      expect(checks, 3);
      expect(events, isEmpty);
      expect(find.text('app'), findsOneWidget);
    });

    testGate('covers the app after the grace, and keeps its state', (
      tester,
    ) async {
      await open(tester, continuous(GateFailure.close));
      answerWith('unknown', ['timeout']);
      await wait(tester, const Duration(minutes: 10));
      expect(find.text('app'), findsOneWidget);
      for (var i = 0; i < 3; i++) {
        await wait(tester, const Duration(seconds: 20));
      }
      expect(events, ['lost root']);
      expect(find.text('app'), findsNothing);
      expect(find.text('wait'), findsOneWidget);
      expect(progress.unavailable, {_root});

      // By itself, without the user.
      answerWith('inactive');
      await wait(tester, const Duration(seconds: 20));
      expect(find.text('app'), findsOneWidget);
      expect(events, ['lost root', 'back']);
      expect(starts, 1);
    });

    testGate('comes back with the button', (tester) async {
      await open(tester, continuous(GateFailure.close, grace: Duration.zero));
      answerWith('unknown');
      await wait(tester, const Duration(minutes: 10));
      await wait(tester, Duration.zero);
      expect(find.text('wait'), findsOneWidget);
      answerWith('inactive');
      progress.retry!();
      await settle(tester);
      expect(find.text('app'), findsOneWidget);
    });

    testGate('a short gap is no loss', (tester) async {
      await open(tester, continuous(GateFailure.close));
      answerWith('unknown');
      await wait(tester, const Duration(minutes: 10));
      answerWith('inactive');
      await wait(tester, const Duration(seconds: 20));
      await wait(tester, const Duration(minutes: 5));
      expect(events, isEmpty);
      expect(find.text('app'), findsOneWidget);
    });

    testGate('can leave the app open', (tester) async {
      await open(tester, continuous(GateFailure.stayOpen));
      answerWith('unknown');
      await wait(tester, const Duration(minutes: 10));
      await wait(tester, const Duration(minutes: 1));
      expect(events, ['lost root']);
      expect(find.text('app'), findsOneWidget);
    });

    testGate('a threat that it finds locks at once', (tester) async {
      await open(tester, continuous(GateFailure.stayOpen));
      answerWith('active');
      await wait(tester, const Duration(minutes: 10));
      expect(find.text('locked root'), findsOneWidget);
    });

    testGate('verifies before it shows the app after a long time away', (
      tester,
    ) async {
      await open(
        tester,
        continuous(GateFailure.close, maxAge: const Duration(milliseconds: 20)),
      );
      answerWith('unknown');
      for (final state in [
        AppLifecycleState.inactive,
        AppLifecycleState.hidden,
      ]) {
        binding.handleAppLifecycleStateChanged(state);
      }
      // Real time, and no timer runs, as when the system suspends the app.
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 40)),
      );
      for (final state in [
        AppLifecycleState.inactive,
        AppLifecycleState.resumed,
      ]) {
        binding.handleAppLifecycleStateChanged(state);
      }
      await tester.pump();
      expect(find.text('app'), findsNothing);
      answerWith('inactive');
      await wait(tester, const Duration(seconds: 20));
      expect(find.text('app'), findsOneWidget);
    });

    testGate('a fallback is no answer, and the server brings it back', (
      tester,
    ) async {
      debugDefaultTargetPlatformOverride = TargetPlatform.android;
      var isDown = false;
      messenger.setMockMethodCallHandler(
        channel,
        (call) async => switch (call.method) {
          'checkThreat' => {'state': 'inactive'},
          'requestIntegrityProof' => {'type': 'playIntegrity', 'token': 't'},
          _ => null,
        },
      );
      handler.configure(
        SecurityConfig(
          recheckInterval: null,
          serverVerification: ServerVerification(
            androidCloudProjectNumber: 1,
            challenge: () async => '0123456789abcdef',
            verify: (_) async => isDown
                ? throw Exception('offline')
                : const ServerVerdict(isDeviceGenuine: true),
          ),
        ),
      );
      await tester.pumpWidget(
        gate(
          {_root},
          required: {_root},
          continuous: continuous(GateFailure.close),
        ),
      );
      await settle(tester);
      await settle(tester);
      expect(starts, 1);
      isDown = true;
      await wait(tester, const Duration(minutes: 10));
      await wait(tester, const Duration(minutes: 1));
      expect(find.text('wait'), findsOneWidget);
      isDown = false;
      await wait(tester, const Duration(seconds: 20));
      await settle(tester);
      expect(find.text('app'), findsOneWidget);
      debugDefaultTargetPlatformOverride = null;
    });

    testWidgets('leaves no timer behind', (tester) async {
      await open(tester, continuous(GateFailure.close));
      answerWith('unknown');
      await wait(tester, const Duration(minutes: 10));
      await tester.pumpWidget(const SizedBox());
      await settle(tester);
    });
  });
}

class _App extends StatefulWidget {
  const _App({required this.onStart});

  final VoidCallback onStart;

  @override
  State<_App> createState() => _AppState();
}

class _AppState extends State<_App> {
  @override
  void initState() {
    super.initState();
    widget.onStart();
  }

  @override
  Widget build(BuildContext context) => const Text('app');
}
