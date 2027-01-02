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

### Checks

| Member | Returns | What it does |
|---|---|---|
| `checkThreat(SecurityThreat threat)` | `Future<ThreatStatus>` | Runs one check now |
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

`GateProgress` has `unavailable`, the required threats without an answer, and `retry`. Guide:
[Wait for the first checks](getting_started.md#wait-for-the-first-checks).

| `SensitivePage` | Type | |
|---|---|---|
| `child` | `Widget` | Required. The page |
| `protections` | `Set<ScreenProtection>` | By default `ScreenProtection.standard` |

## Results

| Type | Values or fields |
|---|---|
| `ThreatStatus` | `state`, `details`, `source` |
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

| Type | Values or fields |
|---|---|
| `RiskOutcome` | `allow`, `monitor`, `warn`, `retry`, `verify`, `deny` |
| `RiskAssessment` | `outcome`, `evidence`, `unavailable`, `unsupported`, `isFallback`, `isStale` |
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
| `onFailure` | – | Called when the local checks took over |

It throws an `ArgumentError` if neither platform is turned on, or if `androidKeyAttestation` is on
without `androidCloudProjectNumber`.

| Type | Fields |
|---|---|
| `IntegrityProof` | `type`, `challenge`, `token`, `keyId`, `keyAttestation`, `toJson()` |
| `IntegrityProofType` | `playIntegrity`, `appAttestKey`, `appAttestAssertion` |
| `ServerVerdict` | `isAppGenuine`, `isDeviceGenuine`, `isFromStore`, `isBootGenuine`, `isAppAttestKeySaved`, `ServerVerdict.fromJson()` |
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
