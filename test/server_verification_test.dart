import 'dart:async';

import 'package:app_security_handler/app_security_handler.dart';
import 'package:app_security_handler/src/platform/method_channel_security.dart';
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
      expect(app.source, ThreatSource.local);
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
}
