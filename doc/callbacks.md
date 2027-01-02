# Start with callbacks

`initialize` describes your app, starts the checks and calls your functions with what they find.
It is the shortest way to use the package, and everything else still works next to it.

## Three steps

**1. Configure** and **2. register callbacks and initialize**, in `main`:

```dart
Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await AppSecurityHandler.instance.initialize(
    config: SecurityConfig(
      androidPackageName: 'com.example.app',
      androidCertificateHashes: ['<base64 SHA-256 of the signing certificate>'],
      iosBundleIds: ['com.example.app'],
      iosTeamId: 'A1B2C3D4E5',
    ),
    callbacks: SecurityCallbacks(
      onRootDetected: (event) => report('root'),
      onJailbreakDetected: (event) => report('jailbreak'),
      onHookDetected: (event) => report('hook'),
      onAppIntegrityFailed: (event) => report('changed app'),
      onUnknown: (event) => report('no answer: ${event.threat.name}'),
      onInitialChecksCompleted: (summary) => print(summary),
      onError: (error) => print(error),
    ),
  );
  runApp(const MyApp());
}
```

[Getting started](getting_started.md#where-to-find-the-values) shows where the values are.

**3. Handle the events.** A callback tells you what was found. What happens then is your decision:
log it, warn the user, or ask your server. To close the app, use
[`SecurityGate`](getting_started.md#5-use-the-results), which also covers the app in time.

## What runs

- Without `threats` in the config: the [default checks](checks.md#overview), and each check that has
  a callback of its own. So `onInsecureSettings` also turns on `insecureSettings`.
- With `threats`: exactly these. A callback for another check is never called, and
  `SecurityInitialization.problems` says so.
- The malware scan runs only with `malwareRules` in the config, once at each start, on Android. Read
  [its guide](malware_scan.md) first, because Google Play has rules for it.

All listeners share one check. Callbacks, streams, `SecurityGate` and reports together do not ask
the device more often.

## The life of the monitoring

| Call | What happens |
|---|---|
| `initialize` | Sets the config and the callbacks, and starts. Called again, it starts over: the new callbacks get what is found now. Of two calls at the same time, the last one counts |
| `configure` | New values, also while it runs. Checks that are new start, and those that are gone stop |
| `attachListener`, `detachListener` | Changes only the callbacks. New ones first get every result that is there |
| `stopMonitoring`, `startMonitoring` | After `stopMonitoring` no callback is called, also not for a check that was running. Streams and `SecurityGate` go on |
| `refresh` | Checks again now. Only changes are reported |
| `phase` | `stopped`, `checking` or `monitoring`, as a `ValueListenable` |

**`await initialize(...)` is not a verdict.** It returns when the monitoring has started, and the
first checks are then usually still running. For their results:

```dart
final started = await security.initialize(config: config, callbacks: callbacks);
started.problems.forEach(print); // Mistakes in your values
final summary = await started.initialChecks;
```

`SecuritySummary` has `detected`, `unknown`, `unsupported`, `unanswered`, `malware` and `statuses`,
which fits into [`RiskPolicy`](checks.md#one-decision-from-many-results). `isComplete` is false if a
check failed, gave no answer within a minute, or the monitoring was stopped. It does not mean that
the device is safe.

## When a callback is called

Each result is one `SecurityUpdate`, with a `change`:

| `change` | When | Called |
|---|---|---|
| `detected` | The threat is there and was not before. Also each screenshot | Its own callback, `onThreatDetected` |
| `resolved` | It was there, and a check that ran finds nothing | `onThreatResolved` |
| `clear` | The first result, and nothing was found | |
| `updated` | Still there, with other details or from another source | |
| `unknown` | The check could not run. **It resolves nothing** | `onUnknown` |
| `unsupported` | This device does not have the check | `onUnsupported` |

- `onSecurityEvent` is called last for every one of them.
- A threat that stays is reported once. One that goes and comes back is reported again.
- `onScreenRecordingChanged` and `onOngoingCallChanged` are also called at the end of the recording
  or the call, but not for the first "no".
- `onInitialChecksCompleted` comes after the callbacks of the first results.
- Callbacks run on Flutter's main thread. The checks do not, on both platforms. Nothing waits for a
  callback that returns a `Future`.

## Every threat and its callback

| `SecurityThreat` | Android | iOS |
|---|---|---|
| `root` | `onRootDetected` | `onJailbreakDetected` |
| `emulator` | `onEmulatorDetected` | `onSimulatorDetected`, also for a virtual iPhone |
| `bootloader` | `onBootIntegrityFailed` | – |
| `secureHardwareMissing` | `onSecureHardwareMissing` | The same |
| `devMode` | `onDeveloperModeEnabled` | – |
| `adb` | `onAdbEnabled` | – |
| `outdatedSystem` | `onOutdatedSystem` | The same |
| `timeSpoofing` | `onTimeSpoofingDetected` | The same, with `trustedTime` |
| `deviceBinding` | `onDeviceBindingChanged` | The same |
| `deviceIdChanged` | – | `onDeviceIdChanged` |
| `biometricsChanged` | `onBiometricsChanged` | The same |
| `passcodeNotSet` | `onPasscodeNotSet` | The same |
| `hooks` | `onHookDetected` | The same |
| `memoryTampering` | `onMemoryTamperingDetected` | The same |
| `debugger` | `onDebuggerDetected` | The same |
| `automation` | `onAutomationDetected` | – |
| `multiInstance` | `onMultiInstanceDetected` | – |
| `appIntegrity` | `onAppIntegrityFailed` | The same |
| `unofficialStore` | `onUnofficialStoreDetected` | The same |
| `obfuscationIssues` | `onObfuscationIssues` | The same |
| `insecureSettings` | `onInsecureSettings` | The same |
| `vpn` | `onVpnDetected` | The same |
| `unsecureWifi` | `onUnsecureWifiDetected` | – |
| `trafficInterception` | `onTrafficInterceptionDetected` | The same |
| `untrustedAccessibility` | `onUntrustedAccessibilityDetected` | – |
| `untrustedKeyboard` | `onUntrustedKeyboardDetected` | – |
| `locationSpoofing` | `onLocationSpoofingDetected` | The same |
| `screenshot` | `onScreenshot`, 14+ | The same |
| `screenRecording` | `onScreenRecordingChanged`, 15+ | The same |
| `ongoingCall` | `onOngoingCallChanged` | – |
| The malware scan | `onMalwareDetected` | – |

A dash means that iOS or Android does not have the check: `onUnsupported` is called instead. The
[overview](checks.md#overview) has the details, and [each check](checks.md#each-check) what it finds.

Features that find nothing have no callback: pinning throws from your request, and the screen
protections return whether they are on.

## Callbacks that are no threats

These get no `SecurityUpdate`, do not call `onThreatDetected` or `onSecurityEvent`, and no `RiskPolicy` or
`SecurityGate` uses them. Nothing calls them on its own: each needs something from you.

| Callback | Needs | Called when |
|---|---|---|
| `onDeviceControlRisk`, `onScreenCaptureRisk`, `onOverlayRisk`, `onPlayProtectRisk` | [Your server](app_access_risk.md), Android | A new answer of your server has the risk. Once, until it is gone |
| `onUnsafeDeepLink` | You call `validateDeepLinkText` or `validateDeepLink`, or your iOS code calls `RejectedRequests.report` | A [link](deep_link_security.md) breaks your rules |
| `onUnsafeWebViewNavigation`, `onUnsafeWebViewMessage` | You call `validateWebViewNavigationText` or `validateWebViewMessage`, or your iOS code calls `RejectedRequests.report` | An address or a [message](webview_security.md) breaks your rules |
| `onSuspiciousExternalRequest`, `onUntrustedCaller` | Your [Android code](android_ipc_security.md) passes the decision of `IntentPolicy` or `CallerPolicy` to `RejectedRequests.report`. `InternalReceiver` does it itself | It rejected a request |

A rejection in Dart before `initialize`, or while no listener is attached, is not kept. The
`RequestDecision` that you get back is always right.

A rejected request is often an old link or a mistake. It is no proof of an attack, so do not lock the app
because of it.

## What a result means

| | How to see it | Meaning |
|---|---|---|
| Detected | `state` is `detected` | Something was found. It can be a false alarm |
| Not detected | `state` is `notDetected` | Nothing was found. A tool that hides can cause it too |
| Unknown | `onUnknown` | The check exists but gave no answer. Not safe, and no proof |
| Unsupported | `onUnsupported`, `isUnsupported` | This device can never answer. Do not wait for it |
| Stale | `RiskAssessment.stale`, from `ThreatStatus.checkedAt` | The result is too old for your `RiskPolicy` |
| Local fallback | `isFallback`, and `status.fallbackReason` | Your server should have decided, and the device did |
| Server verified | `source` is `ThreatSource.server` | Your server decided |

`details` can name apps or addresses. They are not in `toString()`, so that a log of the event does
not have them.

## Errors

| What | Where it goes |
|---|---|
| A value in the config that can never be right, such as a hash of the wrong length | `ArgumentError` from `SecurityConfig`, at once |
| A value that is probably a mistake, or a callback that can never be called | `SecurityInitialization.problems` |
| A check that fails | `onError`, and `unanswered` in the summary |
| Your callback throws, at once or in its `Future` | `onError` with `isFromCallback`. Without `onError`, it is an uncaught error of your app |
| Your server gives no verdict | `ServerVerification.onFailure` |

None of them stops the monitoring or keeps another callback from being called.

## From streams to callbacks

Nothing has to change: `configure`, `onThreat`, `onSecurityEvent` and the other methods work as
before. To move over:

| Before | Now |
|---|---|
| `configure(config)` | `await initialize(config: config, callbacks: callbacks)` |
| `onThreat(SecurityThreat.root).listen(...)` | `onRootDetected` and `onJailbreakDetected` |
| `onSecurityEvent.listen(...)` | `onSecurityEvent`, which also says what changed |
| `onError:` of `listen` | `onError` |
| `subscription.cancel()` | `stopMonitoring()` |
| `checkThreat` before a payment | The same. A callback is not a fresh answer |
