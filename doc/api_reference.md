# API reference

Every public class and method. One import has them all:

```dart
import 'package:app_security_handler/app_security_handler.dart';
```

The comments in the source code say more, and your editor shows them. To build them as web pages:

```bash
dart doc
```

## `AppSecurityHandler`

The entry point. Use `AppSecurityHandler.instance`.

### Setup

| Member | Returns | What it does |
|---|---|---|
| `configure(SecurityConfig config)` | `void` | Describes your app and chooses the checks. Call it before `runApp` |
| `mode` | `SecurityMode` | The mode given to `configure` |
| `trustCurrentDevice()` | `Future<void>` | Accepts this device, installation and biometrics from now on |

### Callbacks

| Member | Returns | What it does |
|---|---|---|
| `initialize({config, callbacks})` | `Future<SecurityInitialization>` | Describes your app, starts the checks and calls the callbacks |
| `startMonitoring()` | `SecurityInitialization` | Starts again after `stopMonitoring` |
| `stopMonitoring()` | `Future<void>` | Calls no callback any more |
| `attachListener(callbacks)`, `detachListener()` | `void` | Changes only the callbacks |
| `refresh()` | `void` | Checks again now what someone listens to |
| `phase` | `ValueListenable<SecurityPhase>` | `stopped`, `checking` or `monitoring` |

| Type | Fields |
|---|---|
| `SecurityCallbacks` | [One function for each threat](callbacks.md#every-threat-and-its-callback), [nine that are no threats](callbacks.md#callbacks-that-are-no-threats), `onThreatDetected`, `onThreatResolved`, `onUnknown`, `onUnsupported`, `onSecurityEvent`, `onInitialChecksCompleted`, `onError` |
| `SecurityUpdate` | `threat`, `event`, `change`, `status`, `state`, `source`, `details`, `time`, `platform`, `isFallback`, `isUnsupported` |
| `SecurityChange` | `detected`, `resolved`, `clear`, `updated`, `unknown`, `unsupported` |
| `SecurityInitialization` | `initialChecks`, `problems` |
| `SecuritySummary` | `results`, `statuses`, `detected`, `unknown`, `unsupported`, `unanswered`, `malware`, `wasStopped`, `isComplete` |
| `SecurityError` | `error`, `stackTrace`, `threat`, `isFromCallback` |

Guide: [Start with callbacks](callbacks.md).

### Checks

| Member | Returns | What it does |
|---|---|---|
| `checkThreat(SecurityThreat threat)` | `Future<ThreatStatus>` | Runs one check now |
| `checkMemoryIntegrity()` | `Future<MemoryIntegrityReport>` | `memoryTampering`, with types. See [Memory integrity](memory_integrity.md) |
| `accessRisk`, `onAccessRisk`, `checkAccessRisk()` | `AccessRiskReport`, a `Stream` and a `Future` of it | Other apps that could see or control the device, from your server. Android. See [App access risk](app_access_risk.md) |
| `checkAllThreats()` | `Future<Map<SecurityThreat, ThreatStatus>>` | Runs every check in `threats` |
| `onThreat(SecurityThreat threat)` | `Stream<ThreatStatus>` | Follows one check |
| `onSecurityEvent` | `Stream<SecurityEvent>` | Follows every check in `threats` |
| `checkVpn()`, `onVpnChanged` | `VpnStatus` | A running VPN |
| `checkPasscode()`, `onPasscode` | `PasscodeStatus` | The screen lock |
| `checkDevMode()`, `onDevMode` | `DevModeStatus` | The developer options. Android |
| `onScreenshot` | `Stream<ScreenshotEvent>` | Screenshots of the app. Android 14+ and iOS |
| `onScreenRecording` | `Stream<ScreenRecordingStatus>` | Recordings. Android 15+ and iOS |
| `onOngoingCall` | `Stream<CallState>` | Phone and internet calls. Android |
| `RiskPolicy.evaluate(results)` | `RiskAssessment` | Turns the results into one outcome. See [below](#risk-policy) |

Guide: [Checks](checks.md).

### Screen, keyboard and clipboard

The `set...` methods take `{required bool enabled}` and return `Future<bool>`.

| Member | Android | iOS |
|---|---|---|
| `setScreenshotBlocking(enabled:, iosSecureField: false)` | Yes | With `iosSecureField` |
| `setScreenRecordingCover(enabled:)` | – | Yes |
| `setAppSwitcherCover(enabled:)` | 13+ | Yes |
| `setOverlayBlocking(enabled:)` | 12+ | – |
| `setObscuredTouchBlocking(enabled:)` | Yes | – |
| `setScreenControlBlocking(enabled:)` | Yes | – |
| `setNativeWindowProtection(enabled:)` | 10+ | – |
| `setThirdPartyKeyboardBlocking(enabled:)` | – | Yes |
| `isScreenshotBlocked()` | Yes | Yes |
| `isOverlayBlocked()`, `isScreenControlBlocked()` | Yes | Always false |
| `copySensitive(String text, {Duration clearAfter})` | Yes | Yes |

`clearAfter` is one minute by default. Guide: [Screen protection](screen_protection.md).

### Installed apps (Android)

| Member | Returns |
|---|---|
| `scanForMalware(MalwareRules rules)` | `Future<MalwareScan>` |
| `appIcon(String packageName)` | `Future<Uint8List?>`, a PNG |

Guide: [Malware scan](malware_scan.md).

### Network and server

| Member | Returns |
|---|---|
| `AppSecurityHandler.pinnedHttpClient({pins, authorities, context})`, static | `HttpClient` |
| `startReporting(SecurityReporter reporter)` | `SecurityReporting`, with `stop()` |
| `proveRequest(String request, {challenge})` | `Future<IntegrityProof>`, see [One action](server_verification.md#one-action) |

Guides: [Certificate pinning](certificate_pinning.md), [Reports and server
decisions](server.md).

## `SecurityConfig`

Everything is optional.

| Parameter | Type | Default | For |
|---|---|---|---|
| `mode` | `SecurityMode` | `production` | [Builds for testers](getting_started.md#builds-for-testers) |
| `threats` | `Set<SecurityThreat>?` | `SecurityThreat.standard` | [What runs](checks.md#choose-what-runs) |
| `recheckInterval` | `Duration?` | 30 seconds | How often to repeat while the app is open. Null for never |
| `androidPackageName` | `String?` | – | `appIntegrity` |
| `androidCertificateHashes` | `List<String>` | `[]` | `appIntegrity` |
| `iosBundleIds` | `List<String>` | `[]` | `appIntegrity` |
| `iosTeamId` | `String?` | – | `appIntegrity` |
| `androidStores` | `List<String>` | `[]` | `unofficialStore`, `untrustedAccessibility`, `untrustedKeyboard` |
| `trustedTime` | `Future<DateTime> Function()?` | – | `timeSpoofing` |
| `acceptCustomAndroidSystem` | `bool` | `false` | `root` on [custom systems](checks.md#root) |
| `trustedAndroidBootKeys` | `List<String>` | `[]` | [`bootloader`](checks.md#bootloader) on other systems |
| `trustedAccessibilityApps` | `List<String>` | `[]` | `untrustedAccessibility` |
| `trustedKeyboards` | `List<String>` | `[]` | `untrustedKeyboard` |
| `acceptedSettings` | `List<String>` | `[]` | `insecureSettings` |
| `minimumAndroidSdk` | `int?` | – | `outdatedSystem` |
| `minimumAndroidSecurityPatch` | `DateTime?` | – | `outdatedSystem` |
| `minimumIosVersion` | `String?` | – | `outdatedSystem` |
| `serverVerification` | `ServerVerification?` | – | [Server verification](server_verification.md) |
| `malwareRules` | `MalwareRules?` | – | One scan when the callbacks start. Android |

The lists and sets are copied and cannot be changed later. `problems` tells about values that are
probably a mistake, such as an empty package name.

It throws an `ArgumentError` for a hash that is not a base64 SHA-256, also one of a trusted app, a boot
key that is not 64 hex characters, a team ID that is not 10 capital letters and digits, a version that
does not look like `17.4.1`, or a `recheckInterval` below one second.

## Widgets

| `SecurityGate` | Type | |
|---|---|---|
| `lockOn` | `Set<SecurityThreat>` | Required. What locks the app |
| `lockedBuilder` | `Widget Function(BuildContext, Set<SecurityThreat>)` | Required. The locked screen |
| `child` | `Widget` | Required. The app, which keeps its state |
| `onLocked` | `void Function(Set<SecurityThreat>)?` | Called when the app becomes locked |
| `verification` | `GateVerification?` | What to show until the first checks finish. Without it the app is visible at once |

| `GateVerification` | Default | |
|---|---|---|
| `builder` | Required | Builds the screen from a `GateProgress` |
| `timeout` | 10 seconds | The app opens after this time without the missing answers |
| `required` | `{}` | The threats that need a clear answer before the app opens |
| `continuous` | – | [Keeps asking](getting_started.md#keep-verifying-while-the-app-is-open) while the app is open |

| `ContinuousVerification` | Default | |
|---|---|---|
| `whenLost` | Required | `GateFailure.stayOpen` or `GateFailure.close` |
| `maxAge` | 15 minutes | How long an answer counts |
| `grace` | 1 minute | How long an answer can be missing |
| `retryEvery` | 30 seconds | How often to ask again meanwhile |
| `onLost`, `onRestored` | – | Called when answers are lost, and when all are back |

`GateProgress` has `unavailable`, the required threats without an answer, and `retry`. Guide:
[Wait for the first checks](getting_started.md#wait-for-the-first-checks).

| `SensitivePage` | Type | |
|---|---|---|
| `child` | `Widget` | Required. The page |
| `protections` | `Set<ScreenProtection>` | By default `ScreenProtection.standard` |

## Results

| Type | Values or fields |
|---|---|
| `ThreatStatus` | `state`, `details`, `source`, `fallbackReason`, `checkedAt` |
| `MemoryIntegrityReport` | `status`, `state`, `findings`, `unchecked`, `isComplete`, and `MemoryIntegrityReport.of(status)` |
| `MemoryFinding` | `kind` (`MemoryFindingKind`), `name`, `confidence` |
| `MemoryFindingKind` | `changedCode`, `writableCode`, `generatedCode`, `changedTable`, `writableTable`, `changedMethod`, `changedImport`, `hiddenLibrary`, `libraryInMemory`, `other` |
| `AccessRiskReport` | `apps` (`AccessRisk`), `playProtect`, `checkedAt`, `isCurrent`, `stateOf(AppCapability)` |
| `AppCapability` | `installed`, `capturing`, `controlling`, `overlays`, `other` |
| `AccessSignal` | `known` and `unknown` with `Installed`, `Capturing`, `Controlling` or `Overlays`, and `other` |
| `SignalState` | `found`, `notFound`, `notEvaluated`, `notReported`, `noAnswer` |
| `AccessRisk` | `signals` (`AccessSignal`), `isEvaluated` |
| `PlayProtectState` | `noIssues`, `noData`, `possibleRisk`, `mediumRisk`, `highRisk`, `unevaluated`, `other` |
| `FallbackReason` | `unreachable`, `noVerdict`, `notJudged` |
| `ThreatState` | `detected`, `notDetected`, `unknown` |
| `ThreatSource` | `local`, `server`, `fallback` |
| `VpnStatus` | `state` (`VpnState`: `active`, `inactive`, `unknown`), `interfaces` |
| `PasscodeStatus` | `enabled`, `notSet`, `unknown` |
| `DevModeStatus` | `enabled`, `disabled`, `unknown` |
| `ScreenshotEvent` | `taken`, `unsupported` |
| `ScreenRecordingStatus` | `recording`, `notRecording`, `unsupported` |
| `CallState` | `started`, `ongoing`, `stopped` |
| `SecurityMode` | `production`, `testing`, and the constant `fromBuild` |

`SecurityEvent` is a sealed class. All have `name` and `state`:

| Event | Extra field | `name` |
|---|---|---|
| `ThreatEvent` | `threat`, `status` | The name of the threat |
| `VpnEvent` | `status` | `vpn` |
| `PasscodeEvent` | `status` | `passcodeNotSet` |
| `DevModeEvent` | `status` | `devMode` |
| `ScreenshotTakenEvent` | `event` | `screenshot` |
| `ScreenRecordingEvent` | `status` | `screenRecording` |
| `OngoingCallEvent` | `call` | `ongoingCall` |

## Requests from outside

Your app passes each request to a policy. Nothing is intercepted.

| `AppSecurityHandler` | Returns | |
|---|---|---|
| `validateDeepLinkText(String, {policy})`, `validateDeepLink(Uri, {policy})` | `RequestDecision` | [Deep links](deep_link_security.md) |
| `validateWebViewNavigationText(String, {policy})`, `validateWebViewNavigation(Uri, {policy})` | `RequestDecision` | [Web views](webview_security.md) |
| `validateWebViewMessage(message, {origin, isMainFrame, policy})` | `RequestDecision` | The same |
| `onRejectedRequest` | `Stream<RequestDecision>` | Everything that was rejected, also by your own native code |

| Type | Values or fields |
|---|---|
| `DeepLinkPolicy` | `schemes`, `hosts`, `paths`, `includeSubdomains`, `ports`, `parameters`, `allowUnknownParameters`, `allowFragment`, `maxLength` |
| `WebViewPolicy` | `hosts`, `allowHttp`, `ports`, `allowAboutBlank`, `messages`, `allowSubframes`, `maxMessageLength` |
| `ValueRule` | `integer`, `boolean`, `oneOf`, `text`, `link`, `custom` |
| `RequestDecision` | `kind` (`RequestKind`), `isAllowed`, `reasons` (`RejectionReason`) |
| `RequestKind` | `deepLink`, `webNavigation`, `webMessage`, `externalRequest`, `caller` |
| `RejectionReason` | The rule that was broken, such as `host` or `unknownExtra`. `other` for one that this version does not know |

## Risk policy

Optional. It runs no check, keeps nothing and sends nothing. Guide:
[One decision from many results](checks.md#one-decision-from-many-results).

| `RiskPolicy` | Default | |
|---|---|---|
| `detected` | `{}` | The outcome for each threat that is found |
| `otherDetected` | `monitor` | For a threat that is not in `detected` |
| `unknown` | `{}` | The outcome for a check without an answer |
| `fallback` | `allow` | When your server could not be reached or gave no verdict at all |
| `weakLimit` | `verify` | The most that weak evidence can lead to |
| `maxAge` | 5 minutes | Older results lead at least to `retry` |
| `required`, `requiredFromServer` | `{}` | The threats that [need an answer](checks.md#require-an-answer) |
| `missing` | `verify` | The outcome without one |
| `maxAgeOf` | `{}` | How old the answer of one check can be |

| Type | Values or fields |
|---|---|
| `RiskOutcome` | `allow`, `monitor`, `warn`, `retry`, `verify`, `deny` |
| `RiskAssessment` | `outcome`, `evidence`, `unavailable`, `unsupported`, `missing`, `stale`, `isFallback`, `isStale` |
| `RiskEvidence` | `threats`, `category`, `confidence`, `source`, `outcome`, `signs` |
| `RiskConfidence` | `weak`, `moderate`, `strong` |
| `RiskCategory` | `device`, `runtime`, `app`, `network`, `user`, `identity` |

## Malware scan

| Type | Fields |
|---|---|
| `MalwareRules` | `blockedPackages`, `blockedHashes`, `allowedPackages`, `trustedInstallers`, `requestedPermissions`, `grantedPermissions`, `signals`, `includeSystemApps`, and the constant `bankingTrojanSignals` |
| `MalwareScan` | `apps`, `sawAllApps` |
| `SuspiciousApp` | `packageName`, `reasons`, `signals`, `name`, `version`, `installer` |
| `MalwareReason` | `blockedPackage`, `blockedHash`, `untrustedInstaller`, `requestedPermissions`, `grantedPermissions`, `signals` |
| `MalwareSignal` | `accessibility`, `overlay`, `sms`, `notifications`, `deviceAdmin`, `installsApps` |

## Server

| `ServerVerification` | Default | |
|---|---|---|
| `challenge` | Required | Gets a random text from your server |
| `verify` | Required | Sends the `IntegrityProof` and returns the `ServerVerdict` |
| `androidCloudProjectNumber` | – | Turns on Play Integrity |
| `androidKeyAttestation` | `false` | Also sends the key attestation. Needs `androidCloudProjectNumber` |
| `iosAppAttest` | `false` | Turns on App Attest |
| `timeout` | 15 seconds | For everything together |
| `reuseFor` | 10 minutes | How long to use a verdict again |
| `decides` | All five on Android, `appIntegrity` on iOS | What your server judges. Without its answer, the local one is a fallback |
| `onFailure` | – | Called when the local checks took over |

It throws an `ArgumentError` if neither platform is turned on, or if `androidKeyAttestation` is on
without `androidCloudProjectNumber`.

| Type | Fields |
|---|---|
| `IntegrityProof` | `type`, `challenge`, `token`, `keyId`, `keyAttestation`, `toJson()` |
| `IntegrityProofType` | `playIntegrity`, `appAttestKey`, `appAttestAssertion` |
| `ServerVerdict` | `isAppGenuine`, `isDeviceGenuine`, `isFromStore`, `isBootGenuine`, `isAppAttestKeySaved`, `accessRisk`, `playProtect`, `ServerVerdict.fromJson()` |
| `SecurityReporter` | See [its options](server.md#options-of-securityreporter) |
| `SecurityReport` | `id`, `time`, `name`, `state`, `details`, `source`, `toJson()` |

## Errors

| Error | When |
|---|---|
| `ArgumentError` | A value that you gave is not valid. It is thrown at once, so that you find it while you develop |
| `CertificatePinningException` | The key does not match, or the client may not connect to the address. A subclass of `HandshakeException` |
| `HandshakeException` | The certificate is not trusted, for example from an authority that is not listed |
| `MissingPluginException` | The platform is not Android or iOS, or the app was not built again after the package was added |
| `StateError` | `proveRequest` without `serverVerification` for this platform |
| `PlatformException`, `TimeoutException` | `proveRequest` got no proof |
| `UnsupportedError` | `scanForMalware`, `appIcon` or `onOngoingCall` outside Android |
