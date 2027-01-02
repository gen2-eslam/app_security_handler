import 'dart:async';

import 'package:app_security_handler/app_security_handler.dart';
import 'package:app_security_handler/src/platform/security_platform.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

class _FakePlatform implements SecurityPlatform {
  final threats = <SecurityThreat, ThreatStatus>{};
  final errors = <SecurityThreat, Object>{};
  final asked = <SecurityThreat>[];

  /// While it is set, no check answers.
  Completer<void>? hold;
  MalwareScan? scan;
  int scans = 0;
  int vpnListens = 0;

  late final StreamController<VpnStatus> vpn =
      StreamController<VpnStatus>.broadcast(
        onListen: () {
          vpnListens++;
          vpn.add(const VpnStatus(VpnState.inactive));
        },
      );
  final recordings = StreamController<ScreenRecordingStatus>.broadcast();
  final screenshots = StreamController<ScreenshotEvent>.broadcast();
  final calls = StreamController<CallState>.broadcast();

  @override
  Future<ThreatStatus> checkThreat(
    SecurityThreat threat,
    SecurityConfig config,
  ) async {
    asked.add(threat);
    final answer =
        threats[threat] ?? const ThreatStatus(ThreatState.notDetected);
    await hold?.future;
    final error = errors[threat];
    if (error != null) throw error;
    return answer;
  }

  @override
  Future<VpnStatus> checkVpn() async => const VpnStatus(VpnState.inactive);

  @override
  Stream<VpnStatus> get onVpnChanged => vpn.stream;

  PasscodeStatus passcode = PasscodeStatus.enabled;
  DevModeStatus devMode = DevModeStatus.disabled;

  @override
  Future<PasscodeStatus> checkPasscode() async => passcode;

  @override
  Future<DevModeStatus> checkDevMode() async => devMode;

  @override
  Stream<ScreenshotEvent> get onScreenshot => screenshots.stream;

  @override
  Stream<ScreenRecordingStatus> get onScreenRecording => recordings.stream;

  @override
  Stream<CallState> get onOngoingCall => calls.stream;

  @override
  Future<MalwareScan> scanForMalware(MalwareRules rules) async {
    scans++;
    return scan ?? (throw StateError('no scan'));
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

const _root = SecurityThreat.root;
const _hooks = SecurityThreat.hooks;
const _found = ThreatStatus(ThreatState.detected, details: ['file:/sbin/su']);
const _gone = ThreatStatus(ThreatState.notDetected);
const _failed = ThreatStatus(ThreatState.unknown, details: ['timeout']);
const _unsupported = ThreatStatus(
  ThreatState.unknown,
  details: ['notSupported'],
);

void main() {
  final binding = TestWidgetsFlutterBinding.ensureInitialized();
  late _FakePlatform platform;
  late AppSecurityHandler handler;
  late List<String> log;

  setUp(() {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    platform = _FakePlatform();
    handler = AppSecurityHandler.withPlatform(platform);
    log = [];
  });

  tearDown(() async {
    await handler.stopMonitoring();
    debugDefaultTargetPlatformOverride = null;
  });

  SecurityConfig config([Set<SecurityThreat> threats = const {_root}]) =>
      SecurityConfig(threats: threats, recheckInterval: null);

  void add(String name, Object? value) => log.add('$name $value');

  /// Logs the named callbacks that the tests use and all general ones.
  SecurityCallbacks logging([String prefix = '']) => SecurityCallbacks(
    onRootDetected: (e) => add('${prefix}root', e.details),
    onHookDetected: (e) => add('${prefix}hook', e.details),
    onThreatDetected: (e) => add('${prefix}detected', e.threat.name),
    onThreatResolved: (e) => add('${prefix}resolved', e.threat.name),
    onUnknown: (e) => add('${prefix}unknown', e.threat.name),
    onUnsupported: (e) => add('${prefix}unsupported', e.threat.name),
    onSecurityEvent: (e) => add('${prefix}event', e.change.name),
    onInitialChecksCompleted: (s) => add('${prefix}done', s.detected.length),
    onError: (e) => add('${prefix}error', e.threat?.name),
  );

  Future<void> leaveAndReturn() {
    [
      AppLifecycleState.inactive,
      AppLifecycleState.hidden,
      AppLifecycleState.inactive,
      AppLifecycleState.resumed,
    ].forEach(binding.handleAppLifecycleStateChanged);
    return pumpEventQueue();
  }

  Future<List<String>> then(ThreatStatus status) async {
    log.clear();
    platform.threats[_root] = status;
    await leaveAndReturn();
    return log.toList();
  }

  test('follows a threat from found to gone and back', () async {
    platform.threats[_root] = _found;
    final started = await handler.initialize(
      config: config(),
      callbacks: logging(),
    );
    await started.initialChecks;
    await pumpEventQueue();
    expect(log, [
      'root [file:/sbin/su]',
      'detected root',
      'event detected',
      'done 1',
    ]);
    expect(await then(_found), isEmpty);
    expect(
      await then(const ThreatStatus(ThreatState.detected, details: ['other'])),
      ['event updated'],
    );
    // That a check cannot run resolves nothing, and is no new finding after it.
    expect(await then(_failed), ['unknown root', 'event unknown']);
    expect(await then(_found), ['event updated']);
    expect(await then(_failed), ['unknown root', 'event unknown']);
    expect(await then(_gone), ['resolved root', 'event resolved']);
    expect(await then(_failed), ['unknown root', 'event unknown']);
    // Nothing was found before, so nothing is resolved.
    expect(await then(_gone), ['event clear']);
    expect(await then(_found), [
      'root [file:/sbin/su]',
      'detected root',
      'event detected',
    ]);
  });

  test('a check that the device does not have is no answer', () async {
    platform.threats[_root] = _unsupported;
    final started = await handler.initialize(
      config: config(),
      callbacks: logging(),
    );
    final summary = await started.initialChecks;
    await pumpEventQueue();
    expect(log, ['unsupported root', 'event unsupported', 'done 0']);
    expect(summary.unsupported, {_root});
    expect(summary.unknown, isEmpty);
    expect(summary.isComplete, isTrue);
    expect(
      const RiskPolicy(required: {_root}).evaluate(summary.statuses).outcome,
      RiskOutcome.verify,
    );
  });

  test('every threat has its own callback, by platform', () async {
    // The name of the callback for each threat, and nothing else is called.
    const android = {
      SecurityThreat.root: 'onRootDetected',
      SecurityThreat.hooks: 'onHookDetected',
      SecurityThreat.memoryTampering: 'onMemoryTamperingDetected',
      SecurityThreat.debugger: 'onDebuggerDetected',
      SecurityThreat.emulator: 'onEmulatorDetected',
      SecurityThreat.appIntegrity: 'onAppIntegrityFailed',
      SecurityThreat.unofficialStore: 'onUnofficialStoreDetected',
      SecurityThreat.secureHardwareMissing: 'onSecureHardwareMissing',
      SecurityThreat.deviceBinding: 'onDeviceBindingChanged',
      SecurityThreat.deviceIdChanged: 'onDeviceIdChanged',
      SecurityThreat.timeSpoofing: 'onTimeSpoofingDetected',
      SecurityThreat.adb: 'onAdbEnabled',
      SecurityThreat.obfuscationIssues: 'onObfuscationIssues',
      SecurityThreat.multiInstance: 'onMultiInstanceDetected',
      SecurityThreat.unsecureWifi: 'onUnsecureWifiDetected',
      SecurityThreat.locationSpoofing: 'onLocationSpoofingDetected',
      SecurityThreat.automation: 'onAutomationDetected',
      SecurityThreat.bootloader: 'onBootIntegrityFailed',
      SecurityThreat.untrustedAccessibility: 'onUntrustedAccessibilityDetected',
      SecurityThreat.biometricsChanged: 'onBiometricsChanged',
      SecurityThreat.outdatedSystem: 'onOutdatedSystem',
      SecurityThreat.insecureSettings: 'onInsecureSettings',
      SecurityThreat.trafficInterception: 'onTrafficInterceptionDetected',
      SecurityThreat.untrustedKeyboard: 'onUntrustedKeyboardDetected',
      SecurityThreat.vpn: 'onVpnDetected',
      SecurityThreat.passcodeNotSet: 'onPasscodeNotSet',
      SecurityThreat.devMode: 'onDeveloperModeEnabled',
      SecurityThreat.screenshot: 'onScreenshot',
      SecurityThreat.screenRecording: 'onScreenRecordingChanged',
      SecurityThreat.ongoingCall: 'onOngoingCallChanged',
    };
    expect(android.keys.toSet(), SecurityThreat.values.toSet());
    final ios = {
      ...android,
      SecurityThreat.root: 'onJailbreakDetected',
      SecurityThreat.emulator: 'onSimulatorDetected',
    }..remove(SecurityThreat.ongoingCall); // Not on iOS.

    final called = <(SecurityThreat, String)>[];
    FutureOr<void> Function(SecurityUpdate) as(String name) =>
        (update) => called.add((update.threat, name));
    final callbacks = SecurityCallbacks(
      onRootDetected: as('onRootDetected'),
      onJailbreakDetected: as('onJailbreakDetected'),
      onEmulatorDetected: as('onEmulatorDetected'),
      onSimulatorDetected: as('onSimulatorDetected'),
      onBootIntegrityFailed: as('onBootIntegrityFailed'),
      onSecureHardwareMissing: as('onSecureHardwareMissing'),
      onDeveloperModeEnabled: as('onDeveloperModeEnabled'),
      onAdbEnabled: as('onAdbEnabled'),
      onOutdatedSystem: as('onOutdatedSystem'),
      onTimeSpoofingDetected: as('onTimeSpoofingDetected'),
      onDeviceBindingChanged: as('onDeviceBindingChanged'),
      onDeviceIdChanged: as('onDeviceIdChanged'),
      onBiometricsChanged: as('onBiometricsChanged'),
      onPasscodeNotSet: as('onPasscodeNotSet'),
      onHookDetected: as('onHookDetected'),
      onMemoryTamperingDetected: as('onMemoryTamperingDetected'),
      onDebuggerDetected: as('onDebuggerDetected'),
      onAutomationDetected: as('onAutomationDetected'),
      onMultiInstanceDetected: as('onMultiInstanceDetected'),
      onAppIntegrityFailed: as('onAppIntegrityFailed'),
      onUnofficialStoreDetected: as('onUnofficialStoreDetected'),
      onObfuscationIssues: as('onObfuscationIssues'),
      onInsecureSettings: as('onInsecureSettings'),
      onVpnDetected: as('onVpnDetected'),
      onUnsecureWifiDetected: as('onUnsecureWifiDetected'),
      onTrafficInterceptionDetected: as('onTrafficInterceptionDetected'),
      onUntrustedAccessibilityDetected: as('onUntrustedAccessibilityDetected'),
      onUntrustedKeyboardDetected: as('onUntrustedKeyboardDetected'),
      onLocationSpoofingDetected: as('onLocationSpoofingDetected'),
      onScreenshot: as('onScreenshot'),
      onScreenRecordingChanged: as('onScreenRecordingChanged'),
      onOngoingCallChanged: as('onOngoingCallChanged'),
    );
    for (final threat in SecurityThreat.values) {
      platform.threats[threat] = _found;
    }
    platform.passcode = PasscodeStatus.notSet;
    platform.devMode = DevModeStatus.enabled;
    for (final (target, names) in [
      (TargetPlatform.android, android),
      (TargetPlatform.iOS, ios),
    ]) {
      debugDefaultTargetPlatformOverride = target;
      called.clear();
      // Without `threats`, a callback is enough to run its check.
      await handler.initialize(
        config: SecurityConfig(recheckInterval: null),
        callbacks: callbacks,
      );
      await pumpEventQueue();
      platform.vpn.add(const VpnStatus(VpnState.active));
      platform.screenshots.add(ScreenshotEvent.taken);
      platform.recordings.add(ScreenRecordingStatus.recording);
      platform.calls.add(CallState.started);
      await pumpEventQueue();
      expect(
        {for (final (threat, name) in called) threat: name},
        names,
        reason: target.name,
      );
      expect(called, hasLength(names.length));
      await handler.stopMonitoring();
    }
  });

  test('events have their own types and states', () async {
    final states = <Object>[];
    await handler.initialize(
      config: config({
        SecurityThreat.vpn,
        SecurityThreat.screenshot,
        SecurityThreat.screenRecording,
        SecurityThreat.ongoingCall,
      }),
      callbacks: SecurityCallbacks(
        onVpnDetected: (e) => states.add(e.event.status.interfaces),
        onScreenshot: (e) => states.add(e.event.event),
        onScreenRecordingChanged: (e) => states.add(e.event.status),
        onOngoingCallChanged: (e) => states.add(e.event.call),
      ),
    );
    await pumpEventQueue();
    platform.recordings.add(ScreenRecordingStatus.notRecording);
    await pumpEventQueue();
    expect(states, isEmpty);
    platform.vpn.add(const VpnStatus(VpnState.active, interfaces: ['tun0']));
    await pumpEventQueue();
    platform.screenshots
      ..add(ScreenshotEvent.taken)
      ..add(ScreenshotEvent.taken);
    await pumpEventQueue();
    platform.recordings
      ..add(ScreenRecordingStatus.recording)
      ..add(ScreenRecordingStatus.notRecording);
    await pumpEventQueue();
    platform.calls
      ..add(CallState.started)
      ..add(CallState.stopped);
    await pumpEventQueue();
    expect(states, [
      ['tun0'],
      ScreenshotEvent.taken,
      ScreenshotEvent.taken,
      ScreenRecordingStatus.recording,
      ScreenRecordingStatus.notRecording,
      CallState.started,
      CallState.stopped,
    ]);
  });

  test('a started monitoring is not a result', () async {
    platform.hold = Completer();
    final started = await handler.initialize(
      config: config(),
      callbacks: logging(),
    );
    expect(handler.phase.value, SecurityPhase.checking);
    expect(log, isEmpty);
    platform.hold!.complete();
    final summary = await started.initialChecks;
    expect(handler.phase.value, SecurityPhase.monitoring);
    expect(summary.results.keys, {_root});
    await handler.stopMonitoring();
    expect(handler.phase.value, SecurityPhase.stopped);
  });

  testWidgets('a check that never answers does not hold the others', (
    tester,
  ) async {
    platform.hold = Completer();
    SecuritySummary? summary;
    await handler.initialize(
      config: config({_root, SecurityThreat.screenshot}),
      callbacks: SecurityCallbacks(
        onInitialChecksCompleted: (s) => summary = s,
      ),
    );
    await tester.pump(const Duration(seconds: 31));
    expect(summary!.unknown, {_root});
    expect(summary!.isComplete, isTrue);
    unawaited(handler.stopMonitoring());
    debugDefaultTargetPlatformOverride = null;
  });

  group('callbacks that fail', () {
    test('go to onError, and stop nothing', () async {
      platform.threats[_root] = _found;
      platform.threats[_hooks] = _found;
      final errors = <SecurityError>[];
      final seen = <SecurityThreat>[];
      await handler.initialize(
        config: config({_root, _hooks}),
        callbacks: SecurityCallbacks(
          onRootDetected: (_) => throw StateError('sync'),
          onHookDetected: (_) async => throw StateError('async'),
          // Its Future has a value, which must not matter.
          onThreatDetected: (_) => Future<bool>.error(StateError('bool')),
          onSecurityEvent: (e) => seen.add(e.threat),
          onInitialChecksCompleted: (_) => throw StateError('done'),
          onError: errors.add,
        ),
      );
      await pumpEventQueue();
      expect(seen, [_root, _hooks]);
      expect(errors, hasLength(5));
      expect(errors.every((e) => e.isFromCallback), isTrue);
      expect(errors.map((e) => e.threat).toSet(), {_root, _hooks, null});
      seen.clear();
      platform.threats[_root] = _gone;
      await leaveAndReturn();
      expect(seen, [_root]);
    });

    test('are uncaught without onError, also onError itself', () async {
      platform.threats[_root] = _found;
      for (final callbacks in [
        SecurityCallbacks(onRootDetected: (_) => throw StateError('x')),
        SecurityCallbacks(
          onRootDetected: (_) => throw StateError('x'),
          onError: (_) async => throw StateError('y'),
        ),
      ]) {
        final uncaught = <Object>[];
        await runZonedGuarded(() async {
          await handler.initialize(config: config(), callbacks: callbacks);
          await pumpEventQueue();
        }, (error, _) => uncaught.add(error));
        expect(uncaught.single, isA<StateError>());
      }
    });

    test('a check that fails is reported and unanswered', () async {
      platform.errors[_root] = StateError('x');
      final started = await handler.initialize(
        config: config({_root, _hooks}),
        callbacks: logging(),
      );
      final summary = await started.initialChecks;
      await pumpEventQueue();
      expect(log, containsAll(['error root', 'event clear', 'done 0']));
      expect(summary.unanswered, {_root});
      expect(summary.isComplete, isFalse);
      expect(
        const RiskPolicy(required: {_root}).evaluate(summary.statuses).missing,
        {_root},
      );
    });
  });

  group('the life of the monitoring', () {
    test('starting again begins anew, without a second listener', () async {
      platform.threats[_root] = _found;
      final threats = {_root, SecurityThreat.vpn};
      await handler.initialize(
        config: config(threats),
        callbacks: logging('a '),
      );
      await pumpEventQueue();
      log.clear();
      final second = await handler.initialize(
        config: config(threats),
        callbacks: logging('b '),
      );
      await second.initialChecks;
      await pumpEventQueue();
      expect(log.where((line) => line.startsWith('a ')), isEmpty);
      expect(log.where((line) => line.startsWith('b root')), hasLength(1));
      expect(platform.asked, [_root, _root]);
      expect(platform.vpnListens, 1);
    });

    test('of two calls at once, the last one counts', () async {
      platform.threats[_root] = _found;
      final both = await Future.wait([
        handler.initialize(config: config(), callbacks: logging('a ')),
        handler.initialize(config: config(), callbacks: logging('b ')),
      ]);
      final first = await both.first.initialChecks;
      final second = await both.last.initialChecks;
      await pumpEventQueue();
      expect(first.wasStopped, isTrue);
      expect(first.isComplete, isFalse);
      expect(second.detected, {_root});
      expect(log.where((line) => line.startsWith('a ')), isEmpty);
      expect(log.where((line) => line.startsWith('b root')), hasLength(1));
      expect(handler.phase.value, SecurityPhase.monitoring);
    });

    test('an answer for the old configuration is dropped', () async {
      final old = platform.hold = Completer();
      platform.threats[_root] = _found;
      await handler.initialize(config: config(), callbacks: logging());
      await pumpEventQueue();
      platform.hold = null;
      platform.threats[_root] = _gone;
      await handler.initialize(config: config(), callbacks: logging());
      await pumpEventQueue();
      old.complete();
      await pumpEventQueue();
      expect(log, ['event clear', 'done 0']);
    });

    test('a new listener never gets a result of the old one', () async {
      platform.threats[_root] = _found;
      // Keeps the check running across the change.
      final other = handler.onSecurityEvent.listen((_) {});
      handler.configure(config());
      await pumpEventQueue();
      platform.threats[_root] = _gone;
      await handler.initialize(config: config(), callbacks: logging());
      await pumpEventQueue();
      expect(log, ['event clear', 'done 0']);

      // The same answer as before still reaches it.
      log.clear();
      await handler.initialize(config: config(), callbacks: logging());
      await pumpEventQueue();
      expect(log, ['event clear', 'done 0']);
      await other.cancel();
    });

    test('nothing is called after stop, and start goes on', () async {
      platform.threats[_root] = _found;
      platform.hold = Completer();
      final started = await handler.initialize(
        config: config({_root, SecurityThreat.screenshot}),
        callbacks: logging(),
      );
      await handler.stopMonitoring();
      expect((await started.initialChecks).wasStopped, isTrue);
      platform.hold!.complete();
      await pumpEventQueue();
      expect(platform.screenshots.hasListener, isFalse);
      await leaveAndReturn();
      expect(log, isEmpty);

      final again = handler.startMonitoring();
      expect(handler.startMonitoring().initialChecks, again.initialChecks);
      await again.initialChecks;
      await pumpEventQueue();
      expect(log.where((line) => line.startsWith('root')), hasLength(1));
    });

    test('a callback can stop it', () async {
      platform.threats[_root] = _found;
      await handler.initialize(
        config: config(),
        callbacks: SecurityCallbacks(
          onRootDetected: (_) => handler.stopMonitoring(),
          onThreatDetected: (_) => log.add('too late'),
          onInitialChecksCompleted: (_) => log.add('too late'),
        ),
      );
      await pumpEventQueue();
      expect(log, isEmpty);
    });

    test(
      'a new listener gets what is there, and the old one nothing',
      () async {
        platform.threats[_root] = _found;
        await handler.initialize(config: config(), callbacks: logging('a '));
        await pumpEventQueue();
        log.clear();
        handler.attachListener(logging('b '));
        await pumpEventQueue();
        expect(log, [
          'b root [file:/sbin/su]',
          'b detected root',
          'b event detected',
          'b done 1',
        ]);
        log.clear();
        handler.detachListener();
        platform.threats[_root] = _gone;
        await leaveAndReturn();
        expect(log, isEmpty);
        // It went on meanwhile.
        handler.attachListener(logging('c '));
        await pumpEventQueue();
        expect(log, ['c event clear', 'c done 0']);
      },
    );

    test('configure changes what runs', () async {
      await handler.initialize(
        config: config({_root, SecurityThreat.screenshot}),
        callbacks: logging(),
      );
      await pumpEventQueue();
      log.clear();
      platform.threats[_hooks] = _found;
      handler.configure(config({_root, _hooks}));
      await pumpEventQueue();
      expect(log, ['hook [file:/sbin/su]', 'detected hooks', 'event detected']);
      expect(platform.screenshots.hasListener, isFalse);
    });

    test('refresh checks again now', () async {
      await handler.initialize(config: config(), callbacks: logging());
      await pumpEventQueue();
      log.clear();
      handler.refresh();
      await pumpEventQueue();
      expect(platform.asked, [_root, _root]);
      expect(log, isEmpty);
      platform.threats[_root] = _found;
      handler.refresh();
      await pumpEventQueue();
      expect(log, contains('detected root'));
    });
  });

  group('the malware scan', () {
    const app = SuspiciousApp(
      packageName: 'com.bad',
      reasons: {MalwareReason.blockedPackage},
    );

    SecurityConfig scanning() => SecurityConfig(
      threats: const {_root},
      malwareRules: const MalwareRules(blockedPackages: {'com.bad'}),
    );

    test('never runs unless it is asked for', () async {
      final started = await handler.initialize(
        config: config(),
        callbacks: SecurityCallbacks(onMalwareDetected: (_) {}),
      );
      expect((await started.initialChecks).malware, isNull);
      expect(platform.scans, 0);
      expect(started.problems.single, contains('malwareRules'));
      debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
      await handler.initialize(
        config: scanning(),
        callbacks: const SecurityCallbacks(),
      );
      expect(platform.scans, 0);
    });

    test(
      'reports apps once, and an empty result only in the summary',
      () async {
        final found = <MalwareScan>[];
        for (final apps in [
          [app],
          <SuspiciousApp>[],
        ]) {
          platform.scan = MalwareScan(apps: apps, sawAllApps: false);
          final started = await handler.initialize(
            config: scanning(),
            callbacks: SecurityCallbacks(onMalwareDetected: found.add),
          );
          final summary = await started.initialChecks;
          expect(summary.malware!.sawAllApps, isFalse);
        }
        expect(found.single.apps.single.packageName, 'com.bad');
      },
    );

    test('that fails is an error', () async {
      final started = await handler.initialize(
        config: scanning(),
        callbacks: logging(),
      );
      expect((await started.initialChecks).malware, isNull);
      await pumpEventQueue();
      expect(log, contains('error null'));
    });
  });

  test('says which callbacks can never be called', () async {
    final started = await handler.initialize(
      config: config(),
      callbacks: SecurityCallbacks(onVpnDetected: (_) {}),
    );
    expect(started.problems.single, contains('vpn'));
  });

  test('does not write details into logs', () async {
    platform.threats[_root] = _found;
    final started = await handler.initialize(
      config: config(),
      callbacks: const SecurityCallbacks(),
    );
    final summary = await started.initialChecks;
    final update = summary.results[_root]!;
    expect(update.details, ['file:/sbin/su']);
    expect('$update $summary', isNot(contains('su,')));
    expect('$update', isNot(contains('/sbin')));
    expect(() => update.details.clear(), throwsUnsupportedError);
    expect(() => summary.results.clear(), throwsUnsupportedError);
    expect(
      '${SecurityError('10.0.0.1', StackTrace.empty)}',
      isNot(contains('10.0.0.1')),
    );
  });

  test('the older API sees the same results', () async {
    platform.threats[_root] = _found;
    final reports = <SecurityReport>[];
    await handler.initialize(
      config: config(),
      callbacks: const SecurityCallbacks(),
    );
    final reporting = handler.startReporting(
      SecurityReporter(
        send: (each) async => reports.addAll(each),
        delay: Duration.zero,
      ),
    );
    final events = <SecurityEvent>[];
    final subscription = handler.onSecurityEvent.listen(events.add);
    await pumpEventQueue();
    await Future<void>.delayed(const Duration(milliseconds: 5));
    expect(events.single.state, ThreatState.detected);
    expect(reports.single.name, 'root');
    expect((await handler.checkThreat(_root)).state, ThreatState.detected);
    // One check for all listeners, and one for the call.
    expect(platform.asked, [_root, _root]);
    await handler.stopMonitoring();
    events.clear();
    platform.threats[_root] = _gone;
    await leaveAndReturn();
    expect(events.single.state, ThreatState.notDetected);
    await subscription.cancel();
    await reporting.stop();
  });
}
