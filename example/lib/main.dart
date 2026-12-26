import 'dart:async';

import 'package:app_security_handler/app_security_handler.dart';
import 'package:flutter/material.dart';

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
  late final _changes = _security.onVpnChanged;
  late final _passcode = _security.onPasscode;
  late final _devMode = _security.onDevMode;
  late final _recording = _security.onScreenRecording;
  VpnStatus? _checked;
  StreamSubscription<ScreenshotEvent>? _screenshotEvents;
  String _screenshots = 'none yet';
  int _screenshotCount = 0;
  bool _blocking = false;
  bool _covering = false;
  Map<SecurityThreat, ThreatStatus> _threats = const {};

  @override
  void initState() {
    super.initState();
    _check();
    _screenshotEvents = _security.onScreenshot.listen(
      (event) => setState(() {
        _screenshots = switch (event) {
          ScreenshotEvent.taken => 'taken ${++_screenshotCount}',
          ScreenshotEvent.unsupported => 'unsupported',
        };
      }),
      onError: (Object error) => setState(() => _screenshots = '$error'),
    );
  }

  @override
  void dispose() {
    _screenshotEvents?.cancel();
    super.dispose();
  }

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

  Future<void> _check() async {
    final status = await _security.checkVpn();
    final threats = await _security.checkAllThreats();
    if (!mounted) return;
    setState(() {
      _checked = status;
      _threats = threats;
    });
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Security checks')),
      body: ListView(
        children: [
          StreamBuilder<VpnStatus>(
            stream: _changes,
            builder: (context, snapshot) =>
                _StatusTile(title: 'VPN live', status: snapshot.data),
          ),
          _StatusTile(title: 'VPN last manual check', status: _checked),
          StreamBuilder<PasscodeStatus>(
            stream: _passcode,
            builder: (context, snapshot) => ListTile(
              title: Text('Passcode: ${snapshot.data?.name ?? 'not checked'}'),
            ),
          ),
          StreamBuilder<DevModeStatus>(
            stream: _devMode,
            builder: (context, snapshot) => ListTile(
              title: Text(
                'Developer mode: ${snapshot.data?.name ?? 'not checked'}',
              ),
            ),
          ),
          ListTile(title: Text('Screenshots: $_screenshots')),
          SwitchListTile(
            title: const Text('Block screenshots'),
            value: _blocking,
            onChanged: _setBlocking,
          ),
          StreamBuilder<ScreenRecordingStatus>(
            stream: _recording,
            builder: (context, snapshot) => ListTile(
              title: Text(
                'Screen recording: '
                '${snapshot.error ?? snapshot.data?.name ?? 'not checked'}',
              ),
            ),
          ),
          SwitchListTile(
            title: const Text('Black cover while recording (iOS)'),
            value: _covering,
            onChanged: _setCovering,
          ),
          for (final MapEntry(key: threat, value: status) in _threats.entries)
            ListTile(
              title: Text('${threat.name}: ${status.state.name}'),
              subtitle: status.details.isEmpty
                  ? null
                  : Text(status.details.join(', ')),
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

class _StatusTile extends StatelessWidget {
  const _StatusTile({required this.title, required this.status});

  final String title;
  final VpnStatus? status;

  @override
  Widget build(BuildContext context) {
    final interfaces = status?.interfaces ?? const [];
    return ListTile(
      title: Text('$title: ${status?.state.name ?? 'not checked'}'),
      subtitle: interfaces.isEmpty ? null : Text(interfaces.join(', ')),
    );
  }
}
