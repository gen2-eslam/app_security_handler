# Reports and server decisions

A check on the device can be removed by someone who controls the device. These two optional
features bring your server in: one sends it what was found, the other lets it decide.

## Send results to your server

```dart
final reporting = security.startReporting(SecurityReporter(
  send: (reports) => api.sendReports([for (final r in reports) r.toJson()]),
));

// Later, for example when the user signs out.
await reporting.stop();
```

You send with your own client, so pinning and sign-in are yours. Only the checks in
[`threats`](checks.md#choose-what-runs) are sent, and only `detected` results, unless you pass
`shouldReport`. The default `threats` include calls, screenshots and VPN: leave out what your
server does not need. A report has a random ID, the time, the check
and its state. `includeDetails` adds what was found, which can name apps on the device:
tell your users if you turn it on. Reports wait in memory and are sent again after a
failure, and are lost when the app closes.

### Options of `SecurityReporter`

| Option | Default | What it does |
|---|---|---|
| `send` | Required | Sends the reports with your own client. If it throws, they are sent again later |
| `shouldReport` | `SecurityReporter.isDetected` | Chooses which results to report |
| `includeDetails` | `false` | Adds what was found, which can name apps on the device |
| `delay` | 2 seconds | How long to collect results before they are sent together |
| `retryDelays` | 5 seconds, 30 seconds, 2 minutes | How long to wait after each failure |
| `sendTimeout` | 30 seconds | After this, `send` counts as failed. Your server can then get a report twice |
| `maxQueued` | 100 | When more wait, the oldest are dropped |
| `onFailure` | – | Called each time `send` throws or takes too long |

One report as JSON:

```json
{
  "id": "9f2c4e0b7a1d4c3f8e5b6a7c8d9e0f1a",
  "time": "2026-01-31T12:00:00.000Z",
  "name": "root",
  "state": "detected",
  "details": []
}
```

A report that is sent again keeps its `id`, so your server can drop repeats. The time comes
from the device's clock, which can be wrong. If your server decided, or could not be reached, the
report also has `"source": "server"` or `"source": "fallback"`.

## Let your server decide

Your server can decide `appIntegrity`, `unofficialStore`, `root`, `bootloader` and
`emulator` with Play Integrity on Android, and `appIntegrity` with App Attest on iOS.
Without this setting, nothing changes and nothing is sent.

```dart
security.configure(SecurityConfig(
  serverVerification: ServerVerification(
    androidCloudProjectNumber: 123456789012,
    iosAppAttest: true,
    challenge: () => api.integrityChallenge(),
    verify: (proof) async =>
        ServerVerdict.fromJson(await api.verifyIntegrity(proof.toJson())),
    onFailure: (error) => log('Local checks took over: $error'),
  ),
));
```

The server's answer replaces the local check. If the server cannot be reached, the
local checks run and `status.source` is `ThreatSource.fallback`. The setup and what
your server has to do are in [server_verification.md](server_verification.md).
