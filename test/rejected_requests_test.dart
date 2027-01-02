import 'dart:async';

import 'package:app_security_handler/app_security_handler.dart';
import 'package:app_security_handler/src/platform/method_channel_security.dart';
import 'package:app_security_handler/src/platform/security_platform.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

class _FakePlatform implements SecurityPlatform {
  int listens = 0;
  late final rejected = StreamController<RequestDecision>.broadcast(
    onListen: () => listens++,
  );

  @override
  Stream<RequestDecision> get onRejectedRequest => rejected.stream;

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

RequestDecision _rejected(RequestKind kind) =>
    RequestDecision.rejected(kind, {RejectionReason.host});

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late _FakePlatform platform;
  late AppSecurityHandler handler;
  setUp(() {
    platform = _FakePlatform();
    handler = AppSecurityHandler.withPlatform(platform);
    addTearDown(handler.stopMonitoring);
  });
  final config = SecurityConfig(threats: const {});

  test('each kind has its own callback, and is no threat', () async {
    final called = <String>[];
    void Function(RequestDecision) as(String name) =>
        (decision) => called.add('$name ${decision.kind.name}');
    await handler.initialize(
      config: config,
      callbacks: SecurityCallbacks(
        onUnsafeDeepLink: as('link'),
        onUnsafeWebViewNavigation: as('navigation'),
        onUnsafeWebViewMessage: as('message'),
        onSuspiciousExternalRequest: as('request'),
        onUntrustedCaller: as('caller'),
        onThreatDetected: (_) => called.add('threat'),
        onSecurityEvent: (_) => called.add('event'),
      ),
    );
    RequestKind.values.map(_rejected).forEach(platform.rejected.add);
    await pumpEventQueue();
    expect(called, [
      'link deepLink',
      'navigation webNavigation',
      'message webMessage',
      'request externalRequest',
      'caller caller',
    ]);
  });

  test('a callback that throws does not stop the next ones', () async {
    final errors = <SecurityError>[];
    await handler.initialize(
      config: config,
      callbacks: SecurityCallbacks(
        onUntrustedCaller: (_) => throw StateError('mine'),
        onError: errors.add,
      ),
    );
    platform.rejected
      ..add(_rejected(RequestKind.caller))
      ..addError(PlatformException(code: 'broken'))
      ..add(_rejected(RequestKind.caller));
    await pumpEventQueue();
    expect(errors.map((e) => e.isFromCallback), [true, false, true]);
  });

  test('it listens only while someone wants to know', () async {
    await handler.initialize(
      config: config,
      callbacks: const SecurityCallbacks(),
    );
    expect(platform.listens, 0);
    handler.attachListener(SecurityCallbacks(onUntrustedCaller: (_) {}));
    expect(platform.rejected.hasListener, isTrue);
    handler.detachListener();
    await pumpEventQueue();
    expect(platform.rejected.hasListener, isFalse);

    final seen = <RequestDecision>[];
    final subscription = handler.onRejectedRequest.listen(seen.add);
    platform.rejected.add(_rejected(RequestKind.caller));
    await pumpEventQueue();
    expect(seen, [_rejected(RequestKind.caller)]);
    await subscription.cancel();
    expect(platform.rejected.hasListener, isFalse);
  });

  test('a policy reports only what it rejects, without the request', () async {
    final seen = <RequestDecision>[];
    final subscription = handler.onRejectedRequest.listen(seen.add);
    addTearDown(subscription.cancel);
    final links = DeepLinkPolicy(
      schemes: {'https'},
      hosts: {'example.com'},
      paths: {'/orders/:id'},
    );
    final web = WebViewPolicy(hosts: {'example.com'});
    const good = 'https://example.com/orders/7';
    const bad = 'https://evil.test/orders/secret';
    final origin = Uri.parse('https://evil.test');

    expect(handler.validateDeepLinkText(good, policy: links).isAllowed, isTrue);
    handler
      ..validateDeepLink(Uri.parse(good), policy: links)
      ..validateWebViewNavigationText(good, policy: web)
      ..validateWebViewNavigation(Uri.parse(good), policy: web);
    await pumpEventQueue();
    expect(seen, isEmpty);

    handler
      ..validateDeepLinkText(bad, policy: links)
      ..validateDeepLink(Uri.parse(bad), policy: links)
      ..validateWebViewNavigationText(bad, policy: web)
      ..validateWebViewNavigation(Uri.parse(bad), policy: web)
      ..validateWebViewMessage(
        '{"type": "secret"}',
        origin: origin,
        isMainFrame: true,
        policy: web,
      );
    await pumpEventQueue();
    expect(seen.map((e) => e.kind), [
      RequestKind.deepLink,
      RequestKind.deepLink,
      RequestKind.webNavigation,
      RequestKind.webNavigation,
      RequestKind.webMessage,
    ]);
    expect('$seen', isNot(anyOf(contains('secret'), contains('evil'))));
  });

  test('native reports come over the channel', () async {
    const channel = EventChannel('app_security_handler/rejected_requests');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockStreamHandler(
      channel,
      MockStreamHandler.inline(
        onListen: (_, events) => events.success({
          'kind': 'caller',
          'reasons': ['callerUnknown'],
        }),
      ),
    );
    addTearDown(() => messenger.setMockStreamHandler(channel, null));
    final native = AppSecurityHandler.withPlatform(MethodChannelSecurity());
    expect(
      await native.onRejectedRequest.first,
      RequestDecision.rejected(RequestKind.caller, {
        RejectionReason.callerUnknown,
      }),
    );
  });

  test('an answer that cannot be read is still a rejection', () {
    for (final map in <Map<Object?, Object?>?>[
      null,
      {},
      {'kind': 7, 'reasons': 'host'},
      {'kind': 'newer', 'reasons': <Object?>[]},
      {
        'kind': 'externalRequest',
        'reasons': ['newer', null],
      },
    ]) {
      final decision = RequestDecision.fromMap(map);
      expect(decision.isAllowed, isFalse);
      expect(decision.reasons, {RejectionReason.other});
      expect(decision.kind, RequestKind.externalRequest);
    }
    expect(
      RequestDecision.fromMap({
        'kind': 'caller',
        'reasons': ['callerUnknown'],
      }),
      RequestDecision.rejected(RequestKind.caller, {
        RejectionReason.callerUnknown,
      }),
    );
  });
}
