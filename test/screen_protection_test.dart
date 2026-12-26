import 'package:app_security_handler/app_security_handler.dart';
import 'package:app_security_handler/src/platform/method_channel_security.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  final messenger =
      TestWidgetsFlutterBinding.ensureInitialized().defaultBinaryMessenger;
  const channel = MethodChannel('app_security_handler');
  const screenshots = {ScreenProtection.screenshots};

  late AppSecurityHandler handler;

  /// What is on, on the native side.
  late Set<String> on;
  late List<String> calls;
  late bool isBroken;

  setUp(() {
    handler = AppSecurityHandler.withPlatform(MethodChannelSecurity());
    on = {};
    calls = [];
    isBroken = false;
    messenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'setProtection');
      if (isBroken) throw PlatformException(code: 'x');
      final id = call.arguments['id'] as String;
      final enabled = call.arguments['enabled'] as bool;
      calls.add('$id $enabled');
      enabled ? on.add(id) : on.remove(id);
      return enabled;
    });
  });

  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  Widget page(
    String name, [
    Set<ScreenProtection> protections = ScreenProtection.standard,
  ]) => SensitivePage(
    key: ValueKey(name),
    security: handler,
    protections: protections,
    child: const SizedBox(),
  );

  Future<void> show(WidgetTester tester, List<Widget> pages) async {
    await tester.pumpWidget(
      Stack(textDirection: TextDirection.ltr, children: pages),
    );
    await tester.pump();
  }

  testWidgets('stays on until the last page closes', (tester) async {
    await show(tester, [page('a')]);
    final standard = ScreenProtection.standard.map((p) => p.name).toSet();
    expect(on, standard);
    expect(on, isNot(contains('iosScreenshots')));

    calls.clear();
    await show(tester, [page('a'), page('b')]);
    // The first one closes, also when another replaces it at once.
    await show(tester, [page('b')]);
    await show(tester, [page('c')]);
    expect(on, standard);
    expect(calls, isEmpty);

    await show(tester, []);
    expect(on, isEmpty);
  });

  testWidgets('each page can want something else', (tester) async {
    await show(tester, [
      page('a', screenshots),
      page('b', const {ScreenProtection.overlays}),
    ]);
    expect(on, {'screenshots', 'overlays'});
    await show(tester, [page('b', screenshots)]);
    expect(on, {'screenshots'});
  });

  testWidgets('does not turn off what the app turned on', (tester) async {
    await handler.setScreenshotBlocking(enabled: true);
    await show(tester, [page('a', screenshots)]);
    await show(tester, []);
    expect(on, {'screenshots'});

    // And the app does not take it from an open page.
    await show(tester, [page('a', screenshots)]);
    expect(await handler.setScreenshotBlocking(enabled: false), isTrue);
    expect(on, {'screenshots'});
    await show(tester, []);
    expect(on, isEmpty);
  });

  testWidgets('follows a mode that is set later', (tester) async {
    handler.configure(SecurityConfig(mode: SecurityMode.testing));
    await show(tester, [page('a', screenshots)]);
    await handler.setAppSwitcherCover(enabled: true);
    expect(calls, isEmpty);

    handler.configure(SecurityConfig());
    await tester.pump();
    expect(on, {'screenshots', 'appSwitcher'});

    handler.configure(SecurityConfig(mode: SecurityMode.testing));
    await tester.pump();
    expect(on, isEmpty);
  });

  testWidgets('a failure does not break the page, and is tried again', (
    tester,
  ) async {
    isBroken = true;
    await show(tester, [page('a', screenshots)]);
    expect(tester.takeException(), isNull);
    isBroken = false;
    await show(tester, [page('a', screenshots), page('b', screenshots)]);
    expect(on, {'screenshots'});
  });
}
