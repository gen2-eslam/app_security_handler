import 'dart:async';

import 'package:app_security_handler/app_security_handler.dart';
import 'package:app_security_handler/src/platform/method_channel_security.dart';
import 'package:app_security_handler/src/platform/security_platform.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

const _active = VpnStatus(VpnState.active, interfaces: ['utun4']);
const _activeMap = {
  'state': 'active',
  'details': ['utun4'],
};

const _inactive = VpnStatus(VpnState.inactive);

class _FakePlatform implements SecurityPlatform {
  VpnStatus current = _inactive;
  int checks = 0;
  Completer<VpnStatus>? slowVpn;
  Future<PasscodeStatus> Function() passcode = () async =>
      PasscodeStatus.enabled;
  int passcodeChecks = 0;
  final events = StreamController<VpnStatus>.broadcast();

  @override
  Future<VpnStatus> checkVpn() async {
    checks++;
    final slow = slowVpn;
    if (slow != null) return slow.future;
    return current;
  }

  @override
  Stream<VpnStatus> get onVpnChanged => events.stream;

  @override
  Future<PasscodeStatus> checkPasscode() {
    passcodeChecks++;
    return passcode();
  }

  DevModeStatus devMode = DevModeStatus.disabled;
  int devModeChecks = 0;

  @override
  Future<DevModeStatus> checkDevMode() async {
    devModeChecks++;
    return devMode;
  }

  final screenshots = StreamController<ScreenshotEvent>.broadcast();

  @override
  Stream<ScreenshotEvent> get onScreenshot => screenshots.stream;

  @override
  Future<bool> setProtection(ScreenProtection protection, bool enabled) async =>
      enabled;

  final recordings = StreamController<ScreenRecordingStatus>.broadcast();

  @override
  Stream<ScreenRecordingStatus> get onScreenRecording => recordings.stream;

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  final binding = TestWidgetsFlutterBinding.ensureInitialized();
  final messenger = binding.defaultBinaryMessenger;

  group('AppSecurityHandler', () {
    late _FakePlatform platform;
    late AppSecurityHandler handler;
    late List<VpnStatus> received;

    setUp(() {
      platform = _FakePlatform();
      handler = AppSecurityHandler.withPlatform(platform);
      received = [];
    });

    void moveTo(List<AppLifecycleState> states) =>
        states.forEach(binding.handleAppLifecycleStateChanged);

    void background() => moveTo([
      AppLifecycleState.inactive,
      AppLifecycleState.hidden,
      AppLifecycleState.paused,
    ]);

    Future<void> resume() {
      moveTo([
        AppLifecycleState.hidden,
        AppLifecycleState.inactive,
        AppLifecycleState.resumed,
      ]);
      return pumpEventQueue();
    }

    test('checkVpn returns what the platform reports', () async {
      platform.current = _active;
      expect(await handler.checkVpn(), _active);
    });

    test('reports a VPN turned on while in the background', () async {
      final subscription = handler.onVpnChanged.listen(received.add);
      platform.events.add(_inactive);
      await pumpEventQueue();

      background();
      platform.current = _active;
      await resume();
      expect(received, [_inactive, _active]);

      // A late native event for the same change is not repeated.
      platform.events.add(_active);
      await pumpEventQueue();
      expect(received, [_inactive, _active]);
      await subscription.cancel();
    });

    test('a native event wins over a check that started before it', () async {
      final subscription = handler.onVpnChanged.listen(received.add);
      platform.events.add(_inactive);
      await pumpEventQueue();
      final slow = Completer<VpnStatus>();
      platform.slowVpn = slow;
      background();
      await resume();
      platform.events.add(_active);
      await pumpEventQueue();
      slow.complete(_inactive);
      await pumpEventQueue();
      expect(received, [_inactive, _active]);
      await subscription.cancel();
    });

    test('stays quiet on resume when nothing changed', () async {
      final subscription = handler.onVpnChanged.listen(received.add);
      platform.events.add(_inactive);
      await pumpEventQueue();
      background();
      await resume();
      expect(platform.checks, 1);
      expect(received, [_inactive]);
      await subscription.cancel();
    });

    test('stops checking after the last listener cancels', () async {
      await handler.onVpnChanged.listen(received.add).cancel();
      background();
      await resume();
      expect(platform.checks, 0);
      expect(platform.events.hasListener, isFalse);

      final subscription = handler.onVpnChanged.listen(received.add);
      platform.events.add(_active);
      await pumpEventQueue();
      expect(received, [_active]);
      await subscription.cancel();
    });

    group('onPasscode', () {
      late List<PasscodeStatus> passcodes;

      setUp(() => passcodes = []);

      test('checks nothing until someone listens', () async {
        handler.onPasscode;
        final vpn = handler.onVpnChanged.listen(received.add);
        background();
        await resume();
        expect(platform.passcodeChecks, 0);
        await vpn.cancel();
      });

      test('emits the current status, then changes on resume', () async {
        final subscription = handler.onPasscode.listen(passcodes.add);
        await pumpEventQueue();
        expect(passcodes, [PasscodeStatus.enabled]);

        background();
        await resume();
        expect(platform.passcodeChecks, 2);
        expect(passcodes, [PasscodeStatus.enabled]);

        background();
        platform.passcode = () async => PasscodeStatus.notSet;
        await resume();
        expect(passcodes, [PasscodeStatus.enabled, PasscodeStatus.notSet]);
        await subscription.cancel();

        background();
        await resume();
        expect(platform.passcodeChecks, 3);
      });

      test(
        'drops a check that finishes after its listener cancelled',
        () async {
          final slow = Completer<PasscodeStatus>();
          platform.passcode = () => slow.future;
          await handler.onPasscode.listen(passcodes.add).cancel();

          platform.passcode = () async => PasscodeStatus.enabled;
          final subscription = handler.onPasscode.listen(passcodes.add);
          await pumpEventQueue();
          slow.complete(PasscodeStatus.notSet);
          await pumpEventQueue();
          expect(passcodes, [PasscodeStatus.enabled]);
          await subscription.cancel();
        },
      );

      test('passes an error to the listener', () async {
        platform.passcode = () async => throw MissingPluginException();
        final errors = <Object>[];
        final subscription = handler.onPasscode.listen(
          passcodes.add,
          onError: errors.add,
        );
        await pumpEventQueue();
        expect(errors, [isA<MissingPluginException>()]);
        expect(passcodes, isEmpty);
        await subscription.cancel();
      });
    });

    test('checkDevMode returns what the platform reports', () async {
      platform.devMode = DevModeStatus.enabled;
      expect(await handler.checkDevMode(), DevModeStatus.enabled);
    });

    test(
      'onDevMode emits the current status, then changes on resume',
      () async {
        final statuses = <DevModeStatus>[];
        final stream = handler.onDevMode;
        await pumpEventQueue();
        expect(platform.devModeChecks, 0);

        final subscription = stream.listen(statuses.add);
        await pumpEventQueue();
        expect(statuses, [DevModeStatus.disabled]);

        background();
        await resume();
        expect(platform.devModeChecks, 2);
        expect(statuses, [DevModeStatus.disabled]);

        background();
        platform.devMode = DevModeStatus.enabled;
        await resume();
        expect(statuses, [DevModeStatus.disabled, DevModeStatus.enabled]);
        await subscription.cancel();

        background();
        await resume();
        expect(platform.devModeChecks, 3);
      },
    );

    group('onScreenshot', () {
      test('reports every screenshot, including repeated ones', () async {
        final events = <ScreenshotEvent>[];
        final subscription = handler.onScreenshot.listen(events.add);
        platform.screenshots
          ..add(ScreenshotEvent.taken)
          ..add(ScreenshotEvent.taken);
        await pumpEventQueue();
        expect(events, [ScreenshotEvent.taken, ScreenshotEvent.taken]);
        await subscription.cancel();
        expect(platform.screenshots.hasListener, isFalse);
      });

      test('tells every listener that it is unsupported, once', () async {
        final first = <ScreenshotEvent>[];
        final late = <ScreenshotEvent>[];
        final a = handler.onScreenshot.listen(first.add);
        platform.screenshots.add(ScreenshotEvent.unsupported);
        await pumpEventQueue();
        final b = handler.onScreenshot.listen(late.add);
        await pumpEventQueue();
        expect(first, [ScreenshotEvent.unsupported]);
        expect(late, [ScreenshotEvent.unsupported]);
        await a.cancel();
        await b.cancel();
      });

      test('passes an error to the listener', () async {
        final errors = <Object>[];
        final subscription = handler.onScreenshot.listen(
          (_) {},
          onError: errors.add,
        );
        platform.screenshots.addError(PlatformException(code: 'refused'));
        await pumpEventQueue();
        expect(errors, [isA<PlatformException>()]);
        await subscription.cancel();
      });
    });
  });

  group('onScreenRecording', () {
    const recording = ScreenRecordingStatus.recording;
    const notRecording = ScreenRecordingStatus.notRecording;
    late _FakePlatform platform;
    late AppSecurityHandler handler;

    setUp(() {
      platform = _FakePlatform();
      handler = AppSecurityHandler.withPlatform(platform);
    });

    test('gives a late listener the current status', () async {
      final first = <ScreenRecordingStatus>[];
      final late = <ScreenRecordingStatus>[];
      final a = handler.onScreenRecording.listen(first.add);
      platform.recordings.add(recording);
      await pumpEventQueue();
      final b = handler.onScreenRecording.listen(late.add);
      await pumpEventQueue();
      expect(late, [recording]);

      platform.recordings.add(notRecording);
      await pumpEventQueue();
      expect(first, [recording, notRecording]);
      expect(late, first);
      await a.cancel();
      await b.cancel();
    });

    test('does not repeat a status', () async {
      final statuses = <ScreenRecordingStatus>[];
      final subscription = handler.onScreenRecording.listen(statuses.add);
      platform.recordings
        ..add(recording)
        ..add(recording);
      await pumpEventQueue();
      expect(statuses, [recording]);
      await subscription.cancel();
    });

    test('forgets the status when the last listener cancels', () async {
      final a = handler.onScreenRecording.listen((_) {});
      platform.recordings.add(recording);
      await pumpEventQueue();
      await a.cancel();
      expect(platform.recordings.hasListener, isFalse);

      final statuses = <ScreenRecordingStatus>[];
      final b = handler.onScreenRecording.listen(statuses.add);
      await pumpEventQueue();
      expect(statuses, isEmpty);
      platform.recordings.add(recording);
      await pumpEventQueue();
      expect(statuses, [recording]);
      await b.cancel();
    });

    test('passes an error to the listener', () async {
      final errors = <Object>[];
      final subscription = handler.onScreenRecording.listen(
        (_) {},
        onError: errors.add,
      );
      platform.recordings.addError(PlatformException(code: 'refused'));
      await pumpEventQueue();
      expect(errors, [isA<PlatformException>()]);
      await subscription.cancel();
    });
  });

  group('PasscodeStatus.fromMap', () {
    test('reads every state', () {
      expect(
        PasscodeStatus.fromMap({'state': 'active'}),
        PasscodeStatus.enabled,
      );
      expect(
        PasscodeStatus.fromMap({'state': 'inactive'}),
        PasscodeStatus.notSet,
      );
      expect(
        PasscodeStatus.fromMap({'state': 'unknown'}),
        PasscodeStatus.unknown,
      );
    });

    test('is unknown for anything unexpected', () {
      for (final map in [
        null,
        <String, Object?>{},
        {'state': 'other'},
        {'state': 1},
      ]) {
        expect(PasscodeStatus.fromMap(map), PasscodeStatus.unknown);
      }
    });
  });

  group('DevModeStatus.fromMap', () {
    test('reads every state', () {
      expect(DevModeStatus.fromMap({'state': 'active'}), DevModeStatus.enabled);
      expect(
        DevModeStatus.fromMap({'state': 'inactive'}),
        DevModeStatus.disabled,
      );
      expect(
        DevModeStatus.fromMap({'state': 'unknown'}),
        DevModeStatus.unknown,
      );
    });

    test('is unknown for anything unexpected', () {
      for (final map in [
        null,
        <String, Object?>{},
        {'state': 'other'},
        {'state': 1},
      ]) {
        expect(DevModeStatus.fromMap(map), DevModeStatus.unknown);
      }
    });
  });

  group('VpnStatus.fromMap', () {
    test('reads every state', () {
      for (final state in VpnState.values) {
        expect(VpnStatus.fromMap({'state': state.name}).state, state);
      }
    });

    test('is unknown for anything unexpected', () {
      for (final map in [
        null,
        <String, Object?>{},
        {'state': 'other'},
        {'state': 1, 'details': 'utun4'},
      ]) {
        expect(VpnStatus.fromMap(map), const VpnStatus(VpnState.unknown));
      }
    });
  });

  group('MethodChannelSecurity', () {
    const methods = MethodChannel('app_security_handler');
    const events = EventChannel('app_security_handler/vpn');

    tearDown(() {
      messenger.setMockMethodCallHandler(methods, null);
      messenger.setMockStreamHandler(events, null);
    });

    test('checkVpn asks for the vpn check', () async {
      messenger.setMockMethodCallHandler(methods, (call) async {
        expect(call.method, 'check');
        expect(call.arguments, 'vpn');
        return _activeMap;
      });
      expect(await MethodChannelSecurity().checkVpn(), _active);
    });

    test('checkVpn is unknown when the native side fails', () async {
      messenger.setMockMethodCallHandler(
        methods,
        (_) async => throw PlatformException(code: 'error'),
      );
      expect(
        await MethodChannelSecurity().checkVpn(),
        const VpnStatus(VpnState.unknown),
      );
    });

    test('checkPasscode asks for the passcode check', () async {
      messenger.setMockMethodCallHandler(methods, (call) async {
        expect(call.method, 'check');
        expect(call.arguments, 'passcode');
        return {'state': 'inactive', 'details': <String>[]};
      });
      expect(
        await MethodChannelSecurity().checkPasscode(),
        PasscodeStatus.notSet,
      );
    });

    test('checkPasscode is unknown when the native side fails', () async {
      messenger.setMockMethodCallHandler(
        methods,
        (_) async => throw PlatformException(code: 'error'),
      );
      expect(
        await MethodChannelSecurity().checkPasscode(),
        PasscodeStatus.unknown,
      );
    });

    test('checkDevMode asks for the devMode check', () async {
      messenger.setMockMethodCallHandler(methods, (call) async {
        expect(call.method, 'check');
        expect(call.arguments, 'devMode');
        return {'state': 'active', 'details': <String>[]};
      });
      expect(
        await MethodChannelSecurity().checkDevMode(),
        DevModeStatus.enabled,
      );
    });

    test('checkDevMode is unknown when the native side fails', () async {
      messenger.setMockMethodCallHandler(
        methods,
        (_) async => throw PlatformException(code: 'error'),
      );
      expect(
        await MethodChannelSecurity().checkDevMode(),
        DevModeStatus.unknown,
      );
    });

    test('onScreenshot reads both events', () async {
      const channel = EventChannel('app_security_handler/screenshot');
      messenger.setMockStreamHandler(
        channel,
        MockStreamHandler.inline(
          onListen: (_, events) => events
            ..success('taken')
            ..success('unsupported'),
        ),
      );
      addTearDown(() => messenger.setMockStreamHandler(channel, null));
      expect(await MethodChannelSecurity().onScreenshot.take(2).toList(), [
        ScreenshotEvent.taken,
        ScreenshotEvent.unsupported,
      ]);
    });

    test('setScreenshotBlocking returns what the platform answers', () async {
      messenger.setMockMethodCallHandler(methods, (call) async {
        expect(call.method, 'setProtection');
        return (call.arguments as Map)['enabled'];
      });
      final handler = AppSecurityHandler.withPlatform(MethodChannelSecurity());
      expect(await handler.setScreenshotBlocking(enabled: true), isTrue);
      expect(await handler.setScreenshotBlocking(enabled: false), isFalse);
    });

    test(
      'setScreenshotBlocking uses the secure field only on request',
      () async {
        final sent = <Object?>[];
        messenger.setMockMethodCallHandler(methods, (call) async {
          sent.add(call.arguments);
          return true;
        });
        final handler = AppSecurityHandler.withPlatform(
          MethodChannelSecurity(),
        );
        await handler.setScreenshotBlocking(enabled: true);
        await handler.setScreenshotBlocking(
          enabled: true,
          iosSecureField: true,
        );
        await handler.setScreenshotBlocking(enabled: true);
        expect(sent, [
          {'id': 'screenshots', 'enabled': true},
          {'id': 'screenshots', 'enabled': true},
          {'id': 'iosScreenshots', 'enabled': true},
          // Now without it.
          {'id': 'iosScreenshots', 'enabled': false},
          {'id': 'screenshots', 'enabled': true},
        ]);
      },
    );

    test('onScreenRecording reads every status', () async {
      const channel = EventChannel('app_security_handler/screenRecording');
      messenger.setMockStreamHandler(
        channel,
        MockStreamHandler.inline(
          onListen: (_, events) => events
            ..success('recording')
            ..success('notRecording')
            ..success('unsupported'),
        ),
      );
      addTearDown(() => messenger.setMockStreamHandler(channel, null));
      expect(
        await MethodChannelSecurity().onScreenRecording.take(3).toList(),
        ScreenRecordingStatus.values,
      );
    });

    test('setScreenRecordingCover returns what the platform answers', () async {
      messenger.setMockMethodCallHandler(methods, (call) async {
        expect(call.arguments['id'], 'screenRecording');
        return call.arguments['enabled'];
      });
      final handler = AppSecurityHandler.withPlatform(MethodChannelSecurity());
      expect(await handler.setScreenRecordingCover(enabled: true), isTrue);
      expect(await handler.setScreenRecordingCover(enabled: false), isFalse);
    });

    test('onVpnChanged shares one native listener', () async {
      var listens = 0;
      var cancels = 0;
      late MockStreamHandlerEventSink sink;
      messenger.setMockStreamHandler(
        events,
        MockStreamHandler.inline(
          onListen: (_, events) {
            listens++;
            sink = events;
          },
          onCancel: (_) => cancels++,
        ),
      );
      final platform = MethodChannelSecurity();
      final first = <VpnStatus>[];
      final second = <VpnStatus>[];
      final a = platform.onVpnChanged.listen(first.add);
      final b = platform.onVpnChanged.listen(second.add);
      await pumpEventQueue();

      sink.success(_activeMap);
      sink.success({'state': 'inactive', 'details': <String>[]});
      await pumpEventQueue();
      expect(first, [_active, _inactive]);
      expect(second, first);
      expect(listens, 1);

      await a.cancel();
      expect(cancels, 0);
      await b.cancel();
      await pumpEventQueue();
      expect(cancels, 1);
    });
  });
}
