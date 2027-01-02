import 'dart:convert';

import 'package:app_security_handler/app_security_handler.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

const _channel = MethodChannel('lab');

/// In `ashlab://orders/7`, the host is `orders`.
final _links = DeepLinkPolicy(
  schemes: {'ashlab'},
  hosts: {'orders'},
  paths: {'/:id'},
  parameters: {
    'tab': ValueRule.oneOf({'open', 'done'}),
  },
);

/// One line for the runner. All the data of this lab is made up.
void _log(String event, Map<String, Object?> values) =>
    // ignore: avoid_print
    print('LAB ${jsonEncode({'from': 'dart', 'event': event, ...values})}');

void _logDecision(String event, RequestDecision decision) => _log(event, {
  'kind': decision.kind.name,
  'allowed': decision.isAllowed,
  'reasons': [for (final reason in decision.reasons) reason.name],
});

void _checkLink(String? link) {
  if (link == null) return;
  final decision = AppSecurityHandler.instance.validateDeepLinkText(
    link,
    policy: _links,
  );
  _logDecision('link', decision);
}

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const _App());

  final security = AppSecurityHandler.instance;
  _log('listening', {});
  security.onRejectedRequest.listen(
    (decision) => _logDecision('stream', decision),
  );
  await security.initialize(
    config: SecurityConfig(threats: {SecurityThreat.insecureSettings}),
    callbacks: SecurityCallbacks(
      onUnsafeDeepLink: (d) => _logDecision('onUnsafeDeepLink', d),
      onSuspiciousExternalRequest: (d) =>
          _logDecision('onSuspiciousExternalRequest', d),
      onUntrustedCaller: (d) => _logDecision('onUntrustedCaller', d),
      onInsecureSettings: (update) => _log('onInsecureSettings', {
        'state': update.state.name,
        'details': update.details,
      }),
    ),
  );

  _channel.setMethodCallHandler(
    (call) async => _checkLink(call.arguments as String?),
  );
  _checkLink(await _channel.invokeMethod<String>('link'));
}

class _App extends StatelessWidget {
  const _App();

  @override
  Widget build(BuildContext context) => MaterialApp(
    onGenerateRoute: (settings) => MaterialPageRoute<void>(
      settings: settings,
      builder: (context) => _Page(settings.name ?? '?'),
    ),
  );
}

class _Page extends StatefulWidget {
  const _Page(this.name);

  final String name;

  @override
  State<_Page> createState() => _PageState();
}

class _PageState extends State<_Page> {
  @override
  void initState() {
    super.initState();
    _log('page', {'name': widget.name});
  }

  @override
  Widget build(BuildContext context) =>
      Scaffold(body: Center(child: Text('Security lab: ${widget.name}')));
}
