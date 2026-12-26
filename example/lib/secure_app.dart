/// A small payment app that uses the package from start to end:
///
/// ```sh
/// flutter run --release -t lib/secure_app.dart
/// ```
///
/// Copy the parts you need, and replace everything marked with TODO.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:app_security_handler/app_security_handler.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

final security = AppSecurityHandler.instance;
final session = Session();
final api = Api();
final monitor = SecurityMonitor();

void main() {
  WidgetsFlutterBinding.ensureInitialized();

  // 1. Before every other call.
  security.configure(securityConfig);
  // 2. Collects the results of all checks for the pages.
  monitor.start();
  // 3. Your server sees what was found, and can refuse a payment itself.
  security.startReporting(SecurityReporter(send: api.sendReports));
  // 4. For the whole app. The other protections are only for sensitive pages.
  unawaited(security.setAppSwitcherCover(enabled: true));
  if (kDebugMode) unawaited(printInsecureSettings());

  runApp(const SecureApp());
}

// ---------------------------------------------------------------- Your rules

final securityConfig = SecurityConfig(
  // TODO: without these values, appIntegrity is `unknown` and never locks.
  // androidPackageName: 'com.example.app',
  // androidCertificateHashes: ['<base64 SHA-256 from the Play Console>'],
  // iosBundleIds: ['com.example.app'],
  // iosTeamId: 'ABCDE12345',
  threats: {
    ...SecurityThreat.standard,
    SecurityThreat.untrustedAccessibility,
    SecurityThreat.trafficInterception,
    SecurityThreat.untrustedKeyboard,
  },
  // TODO: the strongest check, because your server decides. See
  // doc/server_verification.md.
  // serverVerification: ServerVerification(...),
);

/// Closes the app. Only threats that honest users almost never have.
///
/// Empty while you develop, because a debug build causes some of them.
const lockOn = kReleaseMode
    ? {SecurityThreat.root, SecurityThreat.hooks, SecurityThreat.appIntegrity}
    : <SecurityThreat>{};

/// Stops a payment, but not the app.
const refusePaymentOn = {...lockOn, if (kReleaseMode) SecurityThreat.debugger};

/// Asks the user first. Honest users can have all of these.
const warnings = {
  'trafficInterception': 'Your connection goes through a proxy.',
  'untrustedAccessibility': 'Another app can read your screen.',
  'untrustedKeyboard': 'Your keyboard is not from a store we know.',
  'unsecureWifi': 'This Wi-Fi has no password.',
  'passcodeNotSet': 'Your phone has no screen lock.',
  'ongoingCall': 'You are on a call. We never ask you to pay during a call.',
};

// ------------------------------------------------------------------ Results

/// Keeps the last result of every check.
class SecurityMonitor extends ChangeNotifier {
  final _states = <String, ThreatState>{};

  void start() => security.onSecurityEvent.listen((event) {
    _states[event.name] = event.state;
    notifyListeners();
  }, onError: (Object error) => debugPrint('A check failed: $error'));

  List<String> get activeWarnings => [
    for (final MapEntry(key: name, value: text) in warnings.entries)
      if (_states[name] == ThreatState.detected) text,
  ];

  /// Checks again right now, because the last result can be old.
  Future<PaymentCheck> checkBeforePayment() async {
    final names = refusePaymentOn.toList();
    final results = await Future.wait(names.map(security.checkThreat));
    List<String> having(ThreatState state) => [
      for (final (i, result) in results.indexed)
        if (result.state == state) names[i].name,
    ];
    return (
      detected: having(ThreatState.detected),
      unknown: having(ThreatState.unknown),
    );
  }
}

/// `unknown` is not safe, but it is not proof either: tell your server.
typedef PaymentCheck = ({List<String> detected, List<String> unknown});

/// Problems of your build, and not of the user.
Future<void> printInsecureSettings() async {
  final settings = await security.checkThreat(SecurityThreat.insecureSettings);
  if (settings.state == ThreatState.detected) {
    debugPrint('Fix these settings of the app: ${settings.details}');
  }
}

// ------------------------------------------------- What the package leaves to you

/// TODO: get the token from a sign-in with flutter_appauth or passkeys, and keep
/// it with flutter_secure_storage. Never in SharedPreferences, and never in a log.
class Session {
  String? token;

  void signOut() => token = null;
}

class Api {
  static const _host = 'api.example.com';

  /// Every request of your app has to use this client.
  final HttpClient _client = AppSecurityHandler.pinnedHttpClient(
    pins: {
      // TODO: these two match no server, so every request is refused. The README
      // shows how to make the pin of your key and of a backup key.
      _host: {
        'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        'AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=',
      },
    },
  );

  Future<void> sendReports(List<SecurityReport> reports) =>
      _post('/security-reports', [for (final each in reports) each.toJson()]);

  /// The server has to check the user, the amount and the account again. A changed
  /// app can send anything. TODO: send an ID with each payment, so that the server
  /// does not pay twice.
  Future<void> pay(String account, int amount, PaymentCheck check) => _post(
    '/payments',
    {'account': account, 'amount': amount, 'uncheckedThreats': check.unknown},
  );

  Future<void> _post(String path, Object body) async {
    final request = await _client.postUrl(Uri.https(_host, path));
    request.headers.contentType = ContentType.json;
    if (session.token case final token?) {
      request.headers.set(HttpHeaders.authorizationHeader, 'Bearer $token');
    }
    request.write(jsonEncode(body));
    final response = await request.close();
    await response.drain<void>();
    if (response.statusCode >= 300) {
      throw HttpException('Status ${response.statusCode}');
    }
  }
}

// -------------------------------------------------------------------- Pages

class SecureApp extends StatelessWidget {
  const SecureApp({super.key});

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'Secure app',
    builder: (context, child) => SecurityGate(
      lockOn: lockOn,
      lockedBuilder: (context, threats) => LockedPage(threats),
      onLocked: (_) => session.signOut(),
      child: child!,
    ),
    home: const HomePage(),
  );
}

class LockedPage extends StatelessWidget {
  const LockedPage(this.threats, {super.key});

  final Set<SecurityThreat> threats;

  @override
  Widget build(BuildContext context) => Scaffold(
    body: Center(
      child: Padding(
        padding: const EdgeInsets.all(24),
        // A check can be wrong, so always give the user a way to reach you.
        child: Text(
          'This app cannot run safely on this device.\n'
          'Contact support@example.com with this code: '
          '${threats.map((each) => each.name).join(', ')}',
          textAlign: TextAlign.center,
        ),
      ),
    ),
  );
}

class HomePage extends StatelessWidget {
  const HomePage({super.key});

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('Secure app')),
    body: Column(
      children: [
        const Warnings(),
        ListTile(
          title: const Text('New payment'),
          trailing: const Icon(Icons.chevron_right),
          onTap: () => Navigator.of(context).push(
            MaterialPageRoute<void>(
              builder: (_) => const SensitivePage(child: PaymentPage()),
            ),
          ),
        ),
        ListTile(
          title: const Text('Copy my account number'),
          trailing: const Icon(Icons.copy),
          onTap: () => security.copySensitive(
            '1234567890',
            clearAfter: const Duration(seconds: 30),
          ),
        ),
      ],
    ),
  );
}

class Warnings extends StatelessWidget {
  const Warnings({super.key});

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: monitor,
    builder: (context, _) => Column(
      children: [
        for (final text in monitor.activeWarnings)
          ListTile(leading: const Icon(Icons.warning_amber), title: Text(text)),
      ],
    ),
  );
}

/// Turns the protections on while [child] is open. Put it around every page with
/// passwords, cards or private data.
class SensitivePage extends StatefulWidget {
  const SensitivePage({required this.child, super.key});

  final Widget child;

  @override
  State<SensitivePage> createState() => _SensitivePageState();
}

class _SensitivePageState extends State<SensitivePage> {
  /// One sensitive page can open another, so only the last one turns them off.
  static int _open = 0;

  @override
  void initState() {
    super.initState();
    if (_open++ == 0) unawaited(_protect(true));
  }

  @override
  void dispose() {
    if (--_open == 0) unawaited(_protect(false));
    super.dispose();
  }

  static Future<void> _protect(bool enabled) => Future.wait([
    security.setScreenshotBlocking(enabled: enabled), // Android
    security.setScreenRecordingCover(enabled: enabled), // iOS
    security.setThirdPartyKeyboardBlocking(enabled: enabled), // iOS
    security.setOverlayBlocking(enabled: enabled), // Android 12+
    security.setObscuredTouchBlocking(enabled: enabled), // Android
    // Before Android 14, blind users cannot use the page meanwhile.
    security.setScreenControlBlocking(enabled: enabled), // Android
    security.setNativeWindowProtection(enabled: enabled), // Android 10+
  ]);

  @override
  Widget build(BuildContext context) => widget.child;
}

class PaymentPage extends StatefulWidget {
  const PaymentPage({super.key});

  @override
  State<PaymentPage> createState() => _PaymentPageState();
}

class _PaymentPageState extends State<PaymentPage> {
  final _account = TextEditingController();
  final _amount = TextEditingController();
  bool _isPaying = false;
  String _message = '';

  @override
  void dispose() {
    _account.dispose();
    _amount.dispose();
    super.dispose();
  }

  Future<void> _pay() async {
    final amount = int.tryParse(_amount.text);
    if (!RegExp(r'^\d{10}$').hasMatch(_account.text) ||
        amount == null ||
        amount <= 0) {
      return setState(() => _message = 'Check the account and the amount.');
    }
    setState(() {
      _isPaying = true;
      _message = '';
    });
    final message = await _tryToPay(_account.text, amount);
    if (!mounted) return;
    setState(() {
      _isPaying = false;
      _message = message;
    });
  }

  Future<String> _tryToPay(String account, int amount) async {
    final check = await monitor.checkBeforePayment();
    if (check.detected.isNotEmpty) {
      return 'Payments are off on this device: ${check.detected.join(', ')}';
    }
    final risks = monitor.activeWarnings;
    if (risks.isNotEmpty && !await _confirm(risks)) return 'Cancelled.';
    // TODO: ask for the fingerprint or face here, with local_auth.
    try {
      await api.pay(account, amount, check);
      return 'Paid.';
    } on HandshakeException {
      // Also a CertificatePinningException. Never try again without the pins.
      return 'The connection is not safe. Try another network.';
    } on IOException {
      // The answer can get lost after the server has paid.
      return 'Not confirmed. Look at your payments before you try again.';
    }
  }

  Future<bool> _confirm(List<String> risks) async {
    if (!mounted) return false;
    final answer = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Pay anyway?'),
        content: Text(risks.join('\n\n')),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(false),
            child: const Text('Cancel'),
          ),
          TextButton(
            onPressed: () => Navigator.of(context).pop(true),
            child: const Text('Pay'),
          ),
        ],
      ),
    );
    return answer ?? false;
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('New payment')),
    body: ListView(
      padding: const EdgeInsets.all(16),
      children: [
        TextField(
          controller: _account,
          decoration: const InputDecoration(labelText: 'Account (10 digits)'),
          // Asks the keyboard not to remember what is typed.
          enableIMEPersonalizedLearning: false,
          autocorrect: false,
          enableSuggestions: false,
        ),
        TextField(
          controller: _amount,
          decoration: const InputDecoration(labelText: 'Amount'),
          keyboardType: TextInputType.number,
        ),
        const SizedBox(height: 16),
        FilledButton(
          onPressed: _isPaying ? null : _pay,
          child: const Text('Pay'),
        ),
        const SizedBox(height: 16),
        Text(_message),
      ],
    ),
  );
}
