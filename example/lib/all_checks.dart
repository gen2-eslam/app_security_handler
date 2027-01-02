import 'dart:async';

import 'package:app_security_handler/app_security_handler.dart';
import 'package:flutter/material.dart';

/// The certificates that can sign the Android app, as base64 SHA-256 with commas
/// between them. Set them when you build, with `--dart-define=ANDROID_CERT_HASHES=`.
const _certificateHashes = String.fromEnvironment('ANDROID_CERT_HASHES');

/// The team in the Xcode project. Another team needs `--dart-define=IOS_TEAM_ID=`.
const _teamId = String.fromEnvironment(
  'IOS_TEAM_ID',
  defaultValue: 'TXDCAN6SV4',
);

void main() => runApp(const MyApp());

class MyApp extends StatelessWidget {
  const MyApp({super.key});

  @override
  Widget build(BuildContext context) =>
      const MaterialApp(title: 'App Security Handler', home: SecurityPage());
}

class SecurityPage extends StatefulWidget {
  const SecurityPage({super.key});

  @override
  State<SecurityPage> createState() => _SecurityPageState();
}

class _SecurityPageState extends State<SecurityPage> {
  final _security = AppSecurityHandler.instance;
  final _events = <String, SecurityEvent>{};
  late final StreamSubscription<SecurityEvent> _subscription;
  int _screenshots = 0;
  bool _blocking = false;
  bool _covering = false;
  final _optional = <String>{};

  @override
  void initState() {
    super.initState();
    _security.configure(
      SecurityConfig(
        threats: SecurityThreat.values.toSet(),
        recheckInterval: const Duration(seconds: 10),
        // Without a hash, appIntegrity stays unknown on Android.
        androidPackageName: _certificateHashes.isEmpty
            ? null
            : 'com.appsecurity.app_security_handler_example',
        androidCertificateHashes: _certificateHashes.isEmpty
            ? const []
            : _certificateHashes.split(','),
        iosBundleIds: const ['com.appsecurity.appSecurityHandlerExample'],
        iosTeamId: _teamId,
        minimumAndroidSdk: 34,
        minimumIosVersion: '18.7',
      ),
    );
    _subscription = _security.onSecurityEvent.listen(
      _show,
      onError: (Object error) => debugPrint('A check failed: $error'),
    );
  }

  @override
  void dispose() {
    _subscription.cancel();
    super.dispose();
  }

  void _show(SecurityEvent event) => setState(() {
    _events[event.name] = event;
    if (event case ScreenshotTakenEvent(event: ScreenshotEvent.taken)) {
      _screenshots++;
    }
  });

  Future<void> _setBlocking(bool enabled) async {
    final supported = await _security.setScreenshotBlocking(
      enabled: enabled,
      iosSecureField: true,
    );
    if (mounted) setState(() => _blocking = enabled && supported);
  }

  Future<void> _setCovering(bool enabled) async {
    final supported = await _security.setScreenRecordingCover(enabled: enabled);
    if (mounted) setState(() => _covering = enabled && supported);
  }

  Future<void> _setOptional(
    String title,
    Future<bool> Function({required bool enabled}) set,
    bool enabled,
  ) async {
    final isOn = await set(enabled: enabled);
    if (!mounted) return;
    setState(() => isOn ? _optional.add(title) : _optional.remove(title));
  }

  /// As an app would do before a sensitive action.
  Future<void> _check() async {
    for (final MapEntry(key: threat, value: status)
        in (await _security.checkAllThreats()).entries) {
      if (mounted) _show(ThreatEvent(threat, status));
    }
  }

  String _details(SecurityEvent event) => switch (event) {
    ThreatEvent(:final status) => status.details.join(', '),
    VpnEvent(:final status) => status.interfaces.join(', '),
    ScreenshotTakenEvent() => 'Taken: $_screenshots',
    _ => '',
  };

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Security checks')),
      body: ListView(
        children: [
          SwitchListTile(
            title: const Text('Block screenshots'),
            value: _blocking,
            onChanged: _setBlocking,
          ),
          SwitchListTile(
            title: const Text('Black cover while recording (iOS)'),
            value: _covering,
            onChanged: _setCovering,
          ),
          for (final (title, set) in [
            ('Cover in the app switcher', _security.setAppSwitcherCover),
            (
              'Block other keyboards (iOS)',
              _security.setThirdPartyKeyboardBlocking,
            ),
            ('Block overlays', _security.setOverlayBlocking),
            ('Block obscured touches', _security.setObscuredTouchBlocking),
            ('Block screen control', _security.setScreenControlBlocking),
            ('Protect native dialogs', _security.setNativeWindowProtection),
          ])
            SwitchListTile(
              title: Text(title),
              value: _optional.contains(title),
              onChanged: (enabled) => _setOptional(title, set, enabled),
            ),
          const ListTile(
            title: TextField(
              decoration: InputDecoration(labelText: 'Try your keyboard'),
            ),
          ),
          ListTile(
            title: const Text('Copy a secret for 10 seconds'),
            onTap: () => _security.copySensitive(
              'secret',
              clearAfter: const Duration(seconds: 10),
            ),
          ),
          for (final event in _events.values)
            ListTile(
              title: Text('${event.name}: ${event.state.name}'),
              subtitle: _details(event).isEmpty ? null : Text(_details(event)),
            ),
        ],
      ),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: _check,
        label: const Text('Check now'),
      ),
    );
  }
}
