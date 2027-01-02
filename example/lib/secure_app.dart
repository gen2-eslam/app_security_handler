/// A small payment app that uses the package from start to end:
///
/// ```sh
/// # While you develop: nothing locks.
/// flutter run -t lib/secure_app.dart
///
/// # An APK for testers: fast like the real app, but nothing locks.
/// flutter build apk --release -t lib/secure_app.dart --dart-define=SECURITY_MODE=testing
///
/// # For your users: everything is on.
/// flutter build appbundle --release -t lib/secure_app.dart --obfuscate --split-debug-info=build/symbols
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

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();

  // 1. Before every other call.
  // 2. Collects the results of all checks for the pages.
  final started = await security.initialize(
    config: securityConfig,
    callbacks: monitor.callbacks,
  );
  // Mistakes in the values above, for you and not for the user.
  started.problems.forEach(debugPrint);
  // 3. Your server sees what was found, and can refuse a payment itself.
  security.startReporting(SecurityReporter(send: api.sendReports));
  // 4. For the whole app. The other protections are only for sensitive pages.
  unawaited(security.setAppSwitcherCover(enabled: true));
  if (kDebugMode) unawaited(printInsecureSettings());

  runApp(const SecureApp());
}

// ---------------------------------------------------------------- Your rules

final securityConfig = SecurityConfig(
  // Testing in debug builds and with --dart-define=SECURITY_MODE=testing.
  mode: SecurityMode.fromBuild,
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
  // Android: looks once at the other apps when yours starts. TODO: read
  // doc/malware_scan.md first, because Google Play has rules for it.
  // malwareRules: MalwareRules(signals: MalwareRules.bankingTrojanSignals),
  // TODO: the strongest check, because your server decides. See
  // doc/server_verification.md.
  // serverVerification: ServerVerification(...),
);

/// Closes the app. Only threats that honest users almost never have.
/// In testing mode, SecurityGate does not lock.
const lockOn = {
  SecurityThreat.root,
  SecurityThreat.hooks,
  SecurityThreat.appIntegrity,
};

/// Waits for the first checks, and verifies again while the app is open.
final gateVerification = GateVerification(
  builder: (context, progress) => VerifyingPage(progress),
  required: const {SecurityThreat.root, SecurityThreat.hooks},
  continuous: ContinuousVerification(
    // TODO: decide. `close` covers the app if a check cannot answer any more.
    whenLost: GateFailure.stayOpen,
    onLost: (threats) => debugPrint('No answer any more: $threats'),
  ),
);

/// Decides about a payment. A fresh answer of these three is needed, and the rest
/// asks the user or only tells the server.
const paymentPolicy = RiskPolicy(
  detected: {
    SecurityThreat.root: RiskOutcome.deny,
    SecurityThreat.hooks: RiskOutcome.deny,
    SecurityThreat.appIntegrity: RiskOutcome.deny,
    SecurityThreat.debugger: RiskOutcome.deny,
    // Some honest SDKs change functions too, so this asks for a second proof.
    SecurityThreat.memoryTampering: RiskOutcome.verify,
  },
  required: {SecurityThreat.root, SecurityThreat.hooks},
  // The server asks for a second proof of who the user is.
  missing: RiskOutcome.verify,
  maxAge: Duration(minutes: 1),
);

/// What is checked again right before a payment.
const paymentChecks = {
  ...lockOn,
  SecurityThreat.debugger,
  SecurityThreat.memoryTampering,
};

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

  /// False until every check has answered once.
  bool isReady = false;

  late final callbacks = SecurityCallbacks(
    onSecurityEvent: (update) {
      _states[update.threat.name] = update.state;
      notifyListeners();
    },
    onInitialChecksCompleted: (_) {
      isReady = true;
      notifyListeners();
    },
    // Often an old link, so it is only recorded.
    onUnsafeDeepLink: (decision) => debugPrint('Refused: $decision'),
    onError: (error) => debugPrint('A check failed: $error'),
  );

  /// For testers.
  List<String> get detected => [
    for (final MapEntry(key: name, value: state) in _states.entries)
      if (state == ThreatState.detected) name,
  ];

  List<String> get activeWarnings => [
    for (final MapEntry(key: name, value: text) in warnings.entries)
      if (_states[name] == ThreatState.detected) text,
  ];

  /// Checks again right now, because the last result can be old.
  Future<RiskAssessment> checkBeforePayment() async {
    final threats = paymentChecks.toList();
    final results = await Future.wait(threats.map(security.checkThreat));
    return paymentPolicy.evaluate(Map.fromIterables(threats, results));
  }
}

/// The links that the app opens. TODO: put in your own host and pages.
final links = DeepLinkPolicy(
  schemes: {'https'},
  hosts: {'pay.example.com'},
  paths: {'/orders/:id'},
);

/// The path that a link may open, or null. TODO: call it with the text from your link
/// package. A link never confirms a payment: the user does. See
/// doc/deep_link_security.md.
String? pathOfLink(String link) =>
    security.validateDeepLinkText(link, policy: links).isAllowed
    ? Uri.parse(link).path
    : null;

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
      // TODO: these two match no server, so every request is refused.
      // doc/certificate_pinning.md shows how to make the pin of your key and of a
      // backup key.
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
  ///
  /// The outcome is only a hint for it. TODO: with `serverVerification`, send
  /// `security.proveRequest(...)` too, which a changed app cannot make up. See
  /// doc/server_verification.md#one-action.
  Future<void> pay(String account, int amount, RiskAssessment risk) =>
      _post('/payments', {
        'account': account,
        'amount': amount,
        'risk': risk.outcome.name,
        'unchecked': [
          for (final each in {...risk.unavailable, ...risk.missing}) each.name,
        ],
      });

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
      verification: gateVerification,
      child: child!,
    ),
    home: const HomePage(),
  );
}

/// While the first checks run, and when a required one gives no answer.
class VerifyingPage extends StatelessWidget {
  const VerifyingPage(this.progress, {super.key});

  final GateProgress progress;

  @override
  Widget build(BuildContext context) => Scaffold(
    body: Center(
      child: progress.unavailable.isEmpty
          ? const CircularProgressIndicator()
          : Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                const Text('We could not check this device.'),
                FilledButton(
                  onPressed: progress.retry,
                  child: const Text('Try again'),
                ),
              ],
            ),
    ),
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
        if (security.mode == SecurityMode.testing) const TestingBanner(),
        const Warnings(),
        ListTile(
          title: const Text('New payment'),
          trailing: const Icon(Icons.chevron_right),
          onTap: () => Navigator.of(context).push(
            MaterialPageRoute<void>(
              // Protects the screen while the page is open. Use it for every page with
              // passwords, cards or private data.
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

/// Tells testers that this build is open, and what the checks found.
class TestingBanner extends StatelessWidget {
  const TestingBanner({super.key});

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: monitor,
    builder: (context, _) => ListTile(
      tileColor: Colors.amber,
      title: const Text('TESTING: nothing is locked or blocked'),
      subtitle: Text(
        monitor.isReady
            ? 'Detected: ${monitor.detected.join(', ')}'
            : 'Checking…',
      ),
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
    final risk = await monitor.checkBeforePayment();
    if (security.mode == SecurityMode.production &&
        risk.outcome == RiskOutcome.deny) {
      return 'Payments are off on this device.';
    }
    final risks = monitor.activeWarnings;
    if (risks.isNotEmpty && !await _confirm(risks)) return 'Cancelled.';
    // TODO: ask for the fingerprint or face here, with local_auth.
    try {
      await api.pay(account, amount, risk);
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
