import 'dart:async';

import 'package:app_security_handler/app_security_handler.dart';
import 'package:app_security_handler/src/platform/method_channel_security.dart';
import 'package:app_security_handler/src/server_verifier.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const _covered = [
  SecurityThreat.appIntegrity,
  SecurityThreat.unofficialStore,
  SecurityThreat.root,
  SecurityThreat.bootloader,
  SecurityThreat.emulator,
];
const _good = ServerVerdict(
  isAppGenuine: true,
  isDeviceGenuine: true,
  isFromStore: true,
);

void main() {
  final messenger =
      TestWidgetsFlutterBinding.ensureInitialized().defaultBinaryMessenger;
  const channel = MethodChannel('app_security_handler');

  late AppSecurityHandler handler;
  late List<String> local;
  late List<MethodCall> proofs;
  late List<Object?> accepted;
  late Map<String, Object?> Function() proof;
  late List<Object> failures;

  setUp(() {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    handler = AppSecurityHandler.withPlatform(MethodChannelSecurity());
    local = [];
    proofs = [];
    accepted = [];
    failures = [];
    proof = () => {
      'type': 'playIntegrity',
      'token': 't',
      'provesBootloader': true,
    };
    messenger.setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'checkThreat':
          local.add((call.arguments as Map)['id'] as String);
          return {
            'state': 'active',
            'details': ['local'],
          };
        case 'requestIntegrityProof':
          proofs.add(call);
          return proof();
        case 'setAppAttestKeyAccepted':
          accepted.add(call.arguments);
      }
      return null;
    });
  });

  tearDown(() {
    messenger.setMockMethodCallHandler(channel, null);
    debugDefaultTargetPlatformOverride = null;
  });

  void configure(
    FutureOr<ServerVerdict> Function(IntegrityProof proof) verify, {
    Future<String> Function()? challenge,
    int? project = 123,
    bool appAttest = true,
    bool keyAttestation = false,
    Duration timeout = const Duration(seconds: 5),
    Duration reuseFor = const Duration(minutes: 10),
    Set<SecurityThreat>? decides,
  }) => handler.configure(
    SecurityConfig(
      serverVerification: ServerVerification(
        challenge: challenge ?? () async => '0123456789abcdef',
        verify: (proof) async => verify(proof),
        androidCloudProjectNumber: project,
        iosAppAttest: appAttest,
        androidKeyAttestation: keyAttestation,
        timeout: timeout,
        reuseFor: reuseFor,
        decides: decides,
        onFailure: failures.add,
      ),
    ),
  );

  test('nothing changes without it', () async {
    final all = await handler.checkAllThreats();
    expect(proofs, isEmpty);
    // VPN, passcode and developer mode do not go through `checkThreat`.
    expect(all.keys.map((t) => t.name).toSet().difference(local.toSet()), {
      'vpn',
      'passcodeNotSet',
      'devMode',
    });
    expect(all.values.map((s) => s.source).toSet(), {ThreatSource.local});
  });

  test('nothing changes on a platform that is not turned on', () async {
    configure((_) => _good, project: null);
    final status = await handler.checkThreat(SecurityThreat.root);
    expect(status.source, ThreatSource.local);
    debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
    configure((_) => _good, appAttest: false);
    await handler.checkThreat(SecurityThreat.root);
    expect(proofs, isEmpty);
    expect(
      () => ServerVerification(
        challenge: () async => '',
        verify: (_) async => _good,
      ),
      throwsArgumentError,
    );
  });

  test('sends the key attestation only when it is asked for', () async {
    final sent = <Map<String, Object?>>[];
    ServerVerdict verify(IntegrityProof proof) {
      sent.add(proof.toJson());
      return _good;
    }

    configure(verify);
    await handler.checkThreat(SecurityThreat.bootloader);
    expect(proofs.single.arguments, isNot(contains('keyAttestation')));
    expect(sent.single, isNot(contains('keyAttestation')));

    proof = () => {
      'type': 'playIntegrity',
      'token': 't',
      'provesBootloader': true,
      'keyAttestation': <Object?>['a', 'b'],
    };
    configure(verify, keyAttestation: true);
    await handler.checkThreat(SecurityThreat.bootloader);
    expect((proofs.last.arguments as Map)['keyAttestation'], isTrue);
    expect(sent.last['keyAttestation'], ['a', 'b']);
    expect(
      () => configure(verify, project: null, keyAttestation: true),
      throwsArgumentError,
    );
  });

  test('one request decides the five threats, the rest stay local', () async {
    final sent = <Map<String, Object?>>[];
    configure((proof) {
      sent.add(proof.toJson());
      return _good;
    });
    final all = await handler.checkAllThreats();
    for (final threat in _covered) {
      expect(
        all[threat],
        const ThreatStatus(
          ThreatState.notDetected,
          source: ThreatSource.server,
        ),
      );
      expect(local, isNot(contains(threat.name)));
    }
    expect(all[SecurityThreat.hooks]!.source, ThreatSource.local);
    expect(proofs.single.arguments, {
      'challenge': '0123456789abcdef',
      'cloudProjectNumber': 123,
    });
    expect(sent, [
      {'type': 'playIntegrity', 'challenge': '0123456789abcdef', 'token': 't'},
    ]);
  });

  test(
    'a bad verdict is final, an unknown one leaves it to the device',
    () async {
      configure((_) => const ServerVerdict(isDeviceGenuine: false));
      for (final threat in [
        SecurityThreat.root,
        SecurityThreat.bootloader,
        SecurityThreat.emulator,
      ]) {
        final status = await handler.checkThreat(threat);
        expect(status.state, ThreatState.detected);
        expect(status.source, ThreatSource.server);
      }
      expect(local, isEmpty);
      final app = await handler.checkThreat(SecurityThreat.appIntegrity);
      expect(app.source, ThreatSource.fallback);
      expect(app.fallbackReason, FallbackReason.notJudged);
      expect(local, ['appIntegrity']);
    },
  );

  test('a bad boot alone does not mean root or an emulator', () async {
    Future<Map<SecurityThreat, ThreatSource>> sources(
      ServerVerdict verdict,
    ) async {
      configure((_) => verdict);
      return {
        for (final threat in [
          SecurityThreat.root,
          SecurityThreat.bootloader,
          SecurityThreat.emulator,
        ])
          threat: (await handler.checkThreat(threat)).source,
      };
    }

    // Such as GrapheneOS.
    expect(
      await sources(
        ServerVerdict.fromJson(const {
          'isDeviceGenuine': false,
          'isBootGenuine': false,
        }),
      ),
      {
        SecurityThreat.root: ThreatSource.local,
        SecurityThreat.bootloader: ThreatSource.server,
        SecurityThreat.emulator: ThreatSource.local,
      },
    );
    final bad = await handler.checkThreat(SecurityThreat.bootloader);
    expect(bad.state, ThreatState.detected);

    // Google refused it for another reason.
    configure(
      (_) => const ServerVerdict(isDeviceGenuine: false, isBootGenuine: true),
    );
    final root = await handler.checkThreat(SecurityThreat.root);
    expect(root.state, ThreatState.detected);
    final boot = await handler.checkThreat(SecurityThreat.bootloader);
    expect(boot.state, ThreatState.notDetected);
    expect(boot.source, ThreatSource.server);

    // The attestation also counts where Play Integrity does not prove it.
    proof = () => {'type': 'playIntegrity', 'token': 't'};
    configure(
      (_) => const ServerVerdict(isDeviceGenuine: true, isBootGenuine: true),
    );
    final old = await handler.checkThreat(SecurityThreat.bootloader);
    expect(old.source, ThreatSource.server);
  });

  test('an old Android is asked about its bootloader itself', () async {
    proof = () => {'type': 'playIntegrity', 'token': 't'};
    configure((_) => _good);
    final good = await handler.checkThreat(SecurityThreat.bootloader);
    expect(good.source, ThreatSource.local);
    configure((_) => const ServerVerdict(isDeviceGenuine: false));
    final bad = await handler.checkThreat(SecurityThreat.bootloader);
    expect(bad.source, ThreatSource.server);
  });

  group('the local checks take over', () {
    Future<void> expectFallback() async {
      final status = await handler.checkThreat(SecurityThreat.root);
      expect(
        status,
        const ThreatStatus(
          ThreatState.detected,
          details: ['local'],
          source: ThreatSource.fallback,
        ),
      );
      expect(failures, hasLength(1));
    }

    test('when the server cannot be reached', () async {
      configure((_) => throw Exception('offline'));
      await expectFallback();
    });

    test('when there is no challenge, or a weak one', () async {
      configure((_) => _good, challenge: () async => throw Exception());
      await expectFallback();
      failures.clear();
      configure((_) => _good, challenge: () async => 'short');
      await expectFallback();
      expect(proofs, isEmpty);
    });

    test('when there is no proof', () async {
      proof = () => throw PlatformException(code: 'playIntegrity');
      configure((_) => _good);
      await expectFallback();
    });

    test('when the server takes too long', () async {
      configure(
        (_) => Completer<ServerVerdict>().future,
        timeout: const Duration(milliseconds: 10),
      );
      await expectFallback();
      expect(failures.single, isA<TimeoutException>());
    });

    test('when onFailure itself fails', () async {
      final uncaught = <Object>[];
      await runZonedGuarded(() async {
        handler.configure(
          SecurityConfig(
            serverVerification: ServerVerification(
              challenge: () async => throw Exception('offline'),
              verify: (_) async => _good,
              androidCloudProjectNumber: 1,
              onFailure: (_) => throw StateError('logger'),
            ),
          ),
        );
        final all = await handler.checkAllThreats();
        expect(all[SecurityThreat.root]!.source, ThreatSource.fallback);
      }, (error, _) => uncaught.add(error));
      expect(uncaught.single, isA<StateError>());
    });

    test('but a late verdict counts for the next check', () async {
      final slow = Completer<ServerVerdict>();
      configure((_) => slow.future, timeout: const Duration(milliseconds: 10));
      await expectFallback();
      slow.complete(_good);
      await pumpEventQueue();
      final all = await handler.checkAllThreats();
      expect(all[SecurityThreat.root]!.source, ThreatSource.server);
      expect(proofs, hasLength(1));
    });

    test('until the server is back', () async {
      var isDown = true;
      configure((_) => isDown ? throw Exception() : _good);
      await handler.checkAllThreats();
      isDown = false;
      final all = await handler.checkAllThreats();
      expect(all[SecurityThreat.root]!.source, ThreatSource.server);
      expect(failures, hasLength(1));
    });
  });

  group('an answer without any verdict', () {
    const policy = RiskPolicy(fallback: RiskOutcome.deny);

    test('is a fallback, so the policy decides', () async {
      configure((_) => ServerVerdict.fromJson(const {}));
      for (final threat in _covered) {
        expect(
          await handler.checkThreat(threat),
          const ThreatStatus(
            ThreatState.detected,
            details: ['local'],
            source: ThreatSource.fallback,
          ),
        );
      }
      final all = await handler.checkAllThreats();
      for (final threat in _covered) {
        expect(all[threat]!.source, ThreatSource.fallback);
      }
      expect(all[SecurityThreat.hooks]!.source, ThreatSource.local);
      expect(policy.evaluate(all).isFallback, isTrue);
      expect(policy.evaluate(all).outcome, RiskOutcome.deny);
      expect(const RiskPolicy().evaluate(all).outcome, RiskOutcome.monitor);
      // The server did answer.
      expect(failures, isEmpty);
    });

    test('also if it only says that it has the key', () async {
      debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
      proof = () => {'type': 'appAttestAssertion', 'token': 't', 'keyId': 'k'};
      configure((_) => const ServerVerdict(isAppAttestKeySaved: true));
      final app = await handler.checkThreat(SecurityThreat.appIntegrity);
      expect(app.source, ThreatSource.fallback);
      expect(accepted, [
        {'keyId': 'k', 'accepted': true},
      ]);
    });

    test('a partial one is a fallback for what it leaves out', () async {
      for (final verdict in const [
        ServerVerdict(isAppGenuine: true),
        ServerVerdict(isAppGenuine: false),
        ServerVerdict(isDeviceGenuine: true),
        ServerVerdict(isFromStore: true),
        ServerVerdict(isBootGenuine: true),
      ]) {
        configure((_) => verdict);
        final all = await handler.checkAllThreats();
        expect(
          _covered.where((t) => all[t]!.source == ThreatSource.server),
          isNotEmpty,
        );
        for (final status in all.values.where(
          (s) => s.source == ThreatSource.fallback,
        )) {
          expect(status.fallbackReason, FallbackReason.notJudged);
        }
        expect(policy.evaluate(all).outcome, RiskOutcome.deny);
      }
    });

    test('unless the app says that its server does not judge it', () async {
      configure(
        (_) => const ServerVerdict(isAppGenuine: true),
        decides: {SecurityThreat.appIntegrity},
      );
      final all = await handler.checkAllThreats();
      expect(all[SecurityThreat.appIntegrity]!.source, ThreatSource.server);
      expect(all[SecurityThreat.root]!.source, ThreatSource.local);
      expect(policy.evaluate(all).isFallback, isFalse);
      expect(
        () => configure((_) => _good, decides: {SecurityThreat.hooks}),
        throwsArgumentError,
      );
      expect(
        () => configure((_) => _good, timeout: Duration.zero),
        throwsArgumentError,
      );
      expect(
        () => configure((_) => _good, reuseFor: const Duration(seconds: -1)),
        throwsArgumentError,
      );
    });

    test('until the server has one', () async {
      var verdict = const ServerVerdict();
      configure((_) => verdict);
      final first = await handler.checkThreat(SecurityThreat.root);
      expect(first.source, ThreatSource.fallback);
      verdict = _good;
      final second = await handler.checkThreat(SecurityThreat.root);
      expect(second.source, ThreatSource.server);
    });
  });

  test('checkThreat asks again, the others use a recent verdict', () async {
    configure((_) => _good);
    await handler.checkAllThreats();
    await handler.checkAllThreats();
    await handler.onThreat(SecurityThreat.root).first;
    expect(proofs, hasLength(1));
    await handler.checkThreat(SecurityThreat.root);
    expect(proofs, hasLength(2));
    configure((_) => _good, reuseFor: Duration.zero);
    await handler.checkAllThreats();
    await handler.checkAllThreats();
    expect(proofs, hasLength(4));
  });

  test('keeps an App Attest key only if the server accepts it', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
    proof = () => {'type': 'appAttestKey', 'token': 't', 'keyId': 'k'};
    for (final verdict in [true, false, null]) {
      configure((proof) {
        expect(proof.toJson()['keyId'], 'k');
        return ServerVerdict(isAppGenuine: verdict);
      });
      await handler.checkThreat(SecurityThreat.appIntegrity);
    }
    expect(accepted, [
      {'keyId': 'k', 'accepted': true},
      {'keyId': 'k', 'accepted': false},
      {'keyId': 'k', 'accepted': false},
    ]);
    // The server has the key, but cannot judge the app now.
    for (final genuine in [null, false]) {
      configure(
        (_) => ServerVerdict(isAppGenuine: genuine, isAppAttestKeySaved: true),
      );
      await handler.checkThreat(SecurityThreat.appIntegrity);
    }
    expect(accepted.skip(3), [
      {'keyId': 'k', 'accepted': true},
      {'keyId': 'k', 'accepted': false},
    ]);
    configure((_) => throw Exception('offline'));
    await handler.checkThreat(SecurityThreat.appIntegrity);
    expect(accepted, hasLength(5));
    // App Attest says nothing about a jailbreak.
    final root = await handler.checkThreat(SecurityThreat.root);
    expect(root.state, ThreatState.detected);
  });

  test('a late answer does not undo what a newer one said', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
    var number = 0;
    proof = () => {
      'type': 'appAttestAssertion',
      'token': 't',
      'keyId': 'k${++number}',
    };
    final late = Completer<ServerVerdict>();
    final answers = [late.future, Future.value(_good)];
    configure(
      (_) => answers.removeAt(0),
      timeout: const Duration(milliseconds: 20),
    );
    final first = await handler.checkThreat(SecurityThreat.appIntegrity);
    expect(first.source, ThreatSource.fallback);
    await handler.checkThreat(SecurityThreat.appIntegrity);
    late.complete(const ServerVerdict(isAppGenuine: false));
    await pumpEventQueue();
    expect(accepted, [
      {'keyId': 'k2', 'accepted': true},
    ]);
    final all = await handler.checkAllThreats();
    expect(all[SecurityThreat.appIntegrity]!.state, ThreatState.notDetected);

    // Also when the newer request belongs to another configuration.
    final old = Completer<ServerVerdict>();
    configure((_) => old.future, timeout: const Duration(milliseconds: 20));
    await handler.checkThreat(SecurityThreat.appIntegrity);
    configure((_) => _good);
    await handler.checkThreat(SecurityThreat.appIntegrity);
    old.complete(const ServerVerdict(isAppGenuine: false));
    await pumpEventQueue();
    expect(accepted.last, {'keyId': 'k4', 'accepted': true});
  });

  group('repeats', () {
    testWidgets('never ask the server again', (tester) async {
      configure((_) => _good, reuseFor: Duration.zero);
      final subscription = handler.onThreat(SecurityThreat.root).listen((_) {});
      await tester.pump();
      await tester.pump(const Duration(minutes: 5));
      expect(proofs, hasLength(1));
      expect(local, isEmpty);
      unawaited(subscription.cancel());
      debugDefaultTargetPlatformOverride = null;
    });

    testWidgets('check locally what the server does not judge', (tester) async {
      debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
      proof = () => {'type': 'appAttestAssertion', 'token': 't', 'keyId': 'k'};
      configure((_) => const ServerVerdict(isAppGenuine: true));
      final states = <ThreatStatus>[];
      final subscription = handler
          .onThreat(SecurityThreat.root)
          .listen(states.add);
      await tester.pump();
      await tester.pump(const Duration(seconds: 60));
      expect(proofs, hasLength(1));
      expect(local, ['root', 'root', 'root']);
      expect(states.map((s) => s.source), [ThreatSource.local]);
      unawaited(subscription.cancel());
      debugDefaultTargetPlatformOverride = null;
    });

    testWidgets('stay a fallback without any verdict', (tester) async {
      configure((_) => const ServerVerdict());
      final states = <ThreatStatus>[];
      final subscription = handler
          .onThreat(SecurityThreat.root)
          .listen(states.add);
      await tester.pump();
      await tester.pump(const Duration(seconds: 60));
      expect(proofs, hasLength(1));
      expect(local, ['root', 'root', 'root']);
      expect(states.map((s) => s.source), [ThreatSource.fallback]);
      unawaited(subscription.cancel());
      debugDefaultTargetPlatformOverride = null;
    });

    testWidgets('go on when the server could not be reached', (tester) async {
      configure((_) => throw Exception('offline'));
      final states = <ThreatStatus>[];
      final subscription = handler
          .onThreat(SecurityThreat.root)
          .listen(states.add);
      await tester.pump();
      await tester.pump(const Duration(seconds: 60));
      expect(failures, hasLength(1));
      expect(local, ['root', 'root', 'root']);
      expect(states.map((s) => s.source), [ThreatSource.fallback]);
      unawaited(subscription.cancel());
      debugDefaultTargetPlatformOverride = null;
    });
  });

  group('a bad verdict stays', () {
    const bad = ServerVerdict(isDeviceGenuine: false);
    const root = SecurityThreat.root;
    late FutureOr<ServerVerdict> Function() answer;

    setUp(() {
      // The device itself finds nothing.
      messenger.setMockMethodCallHandler(
        channel,
        (call) async => switch (call.method) {
          'checkThreat' => {'state': 'inactive'},
          'requestIntegrityProof' => proof(),
          _ => null,
        },
      );
      answer = () => bad;
      configure((_) => answer(), reuseFor: Duration.zero);
    });

    test('until the server has another one', () async {
      await handler.checkThreat(root);
      for (final next in <ServerVerdict Function()>[
        () => throw Exception('offline'),
        () => const ServerVerdict(),
        () => throw Exception('offline'),
      ]) {
        answer = next;
        final one = await handler.checkThreat(root);
        final all = await handler.checkAllThreats();
        for (final status in [one, all[root]!]) {
          expect(status.state, ThreatState.detected);
          expect(status.source, ThreatSource.server);
        }
        // It said nothing bad about this one.
        expect(all[SecurityThreat.appIntegrity]!.source, ThreatSource.fallback);
      }
      answer = () => _good;
      final good = await handler.checkThreat(root);
      expect(good.state, ThreatState.notDetected);
      answer = () => throw Exception('offline');
      final away = await handler.checkThreat(root);
      expect(away.source, ThreatSource.fallback);
    });

    test('also if the server then only judges something else', () async {
      await handler.checkThreat(root);
      answer = () => const ServerVerdict(isAppGenuine: true);
      final status = await handler.checkThreat(root);
      expect(status.state, ThreatState.detected);
      expect(status.source, ThreatSource.server);
      // A good verdict is not kept this way.
      answer = () => const ServerVerdict(isFromStore: true);
      final app = await handler.checkThreat(SecurityThreat.appIntegrity);
      expect(app.source, ThreatSource.fallback);
      answer = () => _good;
      expect((await handler.checkThreat(root)).state, ThreatState.notDetected);
    });

    test('each on its own', () async {
      answer = () =>
          const ServerVerdict(isAppGenuine: false, isDeviceGenuine: false);
      await handler.checkThreat(root);
      answer = () => const ServerVerdict(isDeviceGenuine: true);
      final device = await handler.checkThreat(root);
      final app = await handler.checkThreat(SecurityThreat.appIntegrity);
      expect(device.state, ThreatState.notDetected);
      expect(app.state, ThreatState.detected);
      expect(app.source, ThreatSource.server);
    });

    test('a bad boot outlives a good device', () async {
      answer = () =>
          const ServerVerdict(isDeviceGenuine: false, isBootGenuine: false);
      // The bad boot explains it, so the device answers.
      final first = await handler.checkThreat(root);
      expect(first.source, ThreatSource.local);
      answer = () => const ServerVerdict(isDeviceGenuine: true);
      final boot = await handler.checkThreat(SecurityThreat.bootloader);
      expect(boot.state, ThreatState.detected);
      // The boot is fine now. That was never a verdict on root.
      answer = () =>
          const ServerVerdict(isDeviceGenuine: false, isBootGenuine: false);
      await handler.checkThreat(root);
      answer = () => const ServerVerdict(isBootGenuine: true);
      final after = await handler.checkThreat(root);
      expect(after.state, ThreatState.notDetected);
      expect(after.source, ThreatSource.fallback);
    });

    test('and keeps the time at which it was given', () async {
      final before = DateTime.now();
      final first = await handler.checkThreat(root);
      expect(first.checkedAt!.isBefore(before), isFalse);
      await Future<void>.delayed(const Duration(milliseconds: 5));
      answer = () => throw Exception('offline');
      expect((await handler.checkThreat(root)).checkedAt, first.checkedAt);
    });

    test('until configure gets another ServerVerification', () async {
      ServerVerification server() => ServerVerification(
        challenge: () async => '0123456789abcdef',
        verify: (_) async => answer(),
        androidCloudProjectNumber: 1,
      );
      final same = server();
      handler.configure(SecurityConfig(serverVerification: same));
      await handler.checkThreat(root);
      answer = () => throw Exception('offline');
      handler.configure(SecurityConfig(serverVerification: same));
      expect((await handler.checkThreat(root)).state, ThreatState.detected);
      // Such as another user.
      handler.configure(SecurityConfig(serverVerification: server()));
      expect((await handler.checkThreat(root)).source, ThreatSource.fallback);
    });

    test('a failure says why', () async {
      answer = () => throw Exception('offline');
      final away = await handler.checkThreat(root);
      expect(away.fallbackReason, FallbackReason.unreachable);
      answer = () => const ServerVerdict();
      final empty = await handler.checkThreat(root);
      expect(empty.fallbackReason, FallbackReason.noVerdict);
    });
  });

  group('a repeat', () {
    const root = SecurityThreat.root;
    late FutureOr<ServerVerdict> Function() answer;

    ServerVerifier verifier({
      Duration maxAge = Duration.zero,
      Duration reuseFor = Duration.zero,
    }) => ServerVerifier(
      MethodChannelSecurity(),
      ServerVerification(
        challenge: () async => '0123456789abcdef',
        verify: (_) async => answer(),
        androidCloudProjectNumber: 1,
        reuseFor: reuseFor,
        onFailure: failures.add,
      ),
      maxAge: maxAge,
    );

    test('asks again when a good verdict is too old', () async {
      answer = () => _good;
      final server = verifier();
      await server.check(root, canReuse: false);
      answer = () => const ServerVerdict(isDeviceGenuine: false);
      final status = (await server.repeat(root)).status!;
      expect(status.state, ThreatState.detected);
      expect(status.source, ThreatSource.server);
      expect(proofs, hasLength(2));
    });

    test('does not ask while it is young enough, or for reuseFor', () async {
      answer = () => _good;
      for (final server in [
        verifier(maxAge: const Duration(hours: 1)),
        verifier(reuseFor: const Duration(hours: 1)),
      ]) {
        proofs.clear();
        await server.check(root, canReuse: false);
        final status = (await server.repeat(root)).status!;
        expect(status.state, ThreatState.notDetected);
        expect(proofs, hasLength(1));
      }
    });

    test('keeps a bad verdict, also without a network', () async {
      answer = () => const ServerVerdict(isDeviceGenuine: false);
      final server = verifier();
      await server.check(root, canReuse: false);
      answer = () => throw Exception('offline');
      final status = (await server.repeat(root)).status!;
      expect(status.state, ThreatState.detected);
      expect(proofs, hasLength(1));
    });

    test('asks only once if the server is away', () async {
      answer = () => _good;
      final server = verifier();
      await server.check(root, canReuse: false);
      answer = () => throw Exception('offline');
      for (var i = 0; i < 2; i++) {
        final away = await server.repeat(root);
        expect(away.status, isNull);
        expect(away.fallback, FallbackReason.unreachable);
      }
      expect(proofs, hasLength(2));
      expect(failures, hasLength(1));
    });

    test('does not ask about what the server does not judge', () async {
      answer = () => const ServerVerdict(isAppGenuine: true);
      final server = verifier();
      await server.check(root, canReuse: false);
      expect((await server.repeat(root)).status, isNull);
      expect(proofs, hasLength(1));
    });
  });

  group('proveRequest', () {
    const challenge = '0123456789abcdef';
    // printf '%s' '{"to":"A","amount":5}' | openssl dgst -sha256 -binary | base64
    const body = '{"to":"A","amount":5}';
    const bound = '$challenge.4iWi1kyE-PbGenhYnUrMSqNrdbPl_PsxgM4v9IpMg8k=';

    test('binds the proof to the request, and never uses it twice', () async {
      configure((_) => _good);
      final first = await handler.proveRequest(body, challenge: challenge);
      await handler.proveRequest(body, challenge: challenge);
      expect(first.challenge, challenge);
      expect(first.token, 't');
      expect(proofs, hasLength(2));
      expect((proofs.first.arguments as Map)['challenge'], bound);
      await handler.proveRequest('other', challenge: challenge);
      expect((proofs.last.arguments as Map)['challenge'], isNot(bound));
      expect(local, isEmpty);
    });

    test('fails instead of falling back', () async {
      Future<void> prove([String text = challenge]) =>
          handler.proveRequest(body, challenge: text);
      await expectLater(prove(), throwsStateError);
      configure((_) => _good, project: null);
      await expectLater(prove(), throwsStateError);
      configure((_) => _good);
      await expectLater(prove('short'), throwsArgumentError);
      expect(proofs, isEmpty);
      proof = () => throw PlatformException(code: 'playIntegrity');
      await expectLater(prove(), throwsA(isA<PlatformException>()));
      expect(proofs, hasLength(1));
      expect(local, isEmpty);
      expect(failures, isEmpty);
    });

    test('on iOS registers a key first if the server has none', () async {
      debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
      var hasKey = false;
      proof = () {
        final needsKey =
            (proofs.last.arguments as Map)['needsSavedKey'] == true;
        if (needsKey && !hasKey) {
          throw PlatformException(code: 'appAttestNoKey');
        }
        return {
          'type': needsKey ? 'appAttestAssertion' : 'appAttestKey',
          'token': 't',
          'keyId': 'k',
        };
      };
      configure((_) {
        hasKey = true;
        return _good;
      });
      final result = await handler.proveRequest(body, challenge: challenge);
      expect(result.type, IntegrityProofType.appAttestAssertion);
      expect(proofs, hasLength(3));

      hasKey = false;
      configure((_) => throw Exception('offline'));
      await expectLater(
        handler.proveRequest(body, challenge: challenge),
        throwsA(isA<PlatformException>()),
      );
      expect(proofs, hasLength(6));
    });
  });

  test('reads a verdict from JSON', () {
    final verdict = ServerVerdict.fromJson({
      'isAppGenuine': true,
      'isDeviceGenuine': false,
      'isAppAttestKeySaved': true,
    });
    expect(verdict.isAppAttestKeySaved, isTrue);
    expect(verdict.isAppGenuine, isTrue);
    expect(verdict.isDeviceGenuine, isFalse);
    expect(verdict.isFromStore, isNull);
    expect(
      () => ServerVerdict.fromJson({'isAppGenuine': 'true'}),
      throwsA(isA<TypeError>()),
    );
  });

  test('signals about other apps change no verdict', () async {
    const keys = ['isAppGenuine', 'isDeviceGenuine', 'isFromStore'];
    const signals = {
      'accessRisk': {
        'appsDetected': ['UNKNOWN_CONTROLLING', 'UNKNOWN_CAPTURING'],
      },
      'playProtect': 'HIGH_RISK',
    };
    for (final verdict in <Map<String, Object?>>[
      {for (final key in keys) key: true},
      {for (final key in keys) key: false},
      {'isAppGenuine': true},
      {},
    ]) {
      final results = <Map<SecurityThreat, ThreatStatus>>[];
      for (final extra in [const <String, Object?>{}, signals]) {
        configure((_) => ServerVerdict.fromJson({...verdict, ...extra}));
        results.add(await handler.checkAllThreats());
      }
      expect(results.last, results.first);
      for (final threat in _covered) {
        expect(
          results.last[threat]!.fallbackReason,
          results.first[threat]!.fallbackReason,
        );
      }
    }
    expect(proofs, hasLength(8));
  });
}
