import 'package:app_security_handler/app_security_handler.dart';
import 'package:flutter/material.dart';

/// The smallest useful setup: describe the app, say what to do when something is
/// found, and start.
///
/// `all_checks.dart` shows every check and protection on one page, and
/// `secure_app.dart` is a payment app with the advanced parts.
Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await AppSecurityHandler.instance.initialize(
    config: SecurityConfig(
      // In debug builds SecurityGate does not lock. Here it changes nothing else.
      mode: SecurityMode.fromBuild,
      // TODO: with your own values, a changed copy of your app is found.
      // androidPackageName: 'com.example.app',
      // androidCertificateHashes: ['<base64 SHA-256 of your certificate>'],
      // iosBundleIds: ['com.example.app'],
      // iosTeamId: 'ABCDE12345',
    ),
    callbacks: SecurityCallbacks(
      // What matters most, each with a callback of its own.
      onRootDetected: (_) => status.add('This device is rooted'),
      onJailbreakDetected: (_) => status.add('This device is jailbroken'),
      onHookDetected: (_) => status.add('Something changes this app'),
      onDebuggerDetected: (_) => status.add('A debugger is attached'),
      onAppIntegrityFailed: (_) => status.add('This is not the original app'),
      onScreenshot: (_) => status.add('You took a screenshot'),
      // A check that could not run is not a good result.
      onUnknown: (event) => status.add('No answer: ${event.threat.name}'),
      onInitialChecksCompleted: (summary) => status.finish(summary),
      onError: (error) => debugPrint('Security: $error'),
    ),
  );
  // The app starts now. The first checks can still be running.
  runApp(const MyApp());
}

final status = SecurityStatus();

/// What the page shows.
class SecurityStatus extends ChangeNotifier {
  final messages = <String>[];
  String title = 'Checking this device…';

  void add(String message) {
    messages.add(message);
    notifyListeners();
  }

  void finish(SecuritySummary summary) {
    title = summary.detected.isEmpty
        ? 'The first checks found nothing'
        : 'The first checks found: '
              '${summary.detected.map((threat) => threat.name).join(', ')}';
    notifyListeners();
  }
}

class MyApp extends StatelessWidget {
  const MyApp({super.key});

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'App Security Handler',
    home: Scaffold(
      appBar: AppBar(title: const Text('Security status')),
      body: ListenableBuilder(
        listenable: status,
        builder: (context, _) => ListView(
          children: [
            ListTile(title: Text(status.title)),
            for (final message in status.messages)
              ListTile(
                leading: const Icon(Icons.info_outline),
                title: Text(message),
              ),
          ],
        ),
      ),
    ),
  );
}
