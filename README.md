# app_security_handler

Runtime security checks for Flutter apps. It detects a running VPN and
a missing screen lock on Android and iOS, and developer mode on Android. It reports screenshots, and it can pin your server's
certificate key. Every feature is optional: nothing runs until you use it.

> [!WARNING]
> This package does not make an app secure on its own. It checks the device and the app
> while it runs, and protects the screen and the connection. How your app signs users in,
> stores data, checks input and encrypts is **your app's responsibility**. See
> [what your app has to do](#what-your-app-has-to-do).

## Requirements

- Android 11 (API level 30) or later
- iOS 18 or later

Older versions miss security fixes that an app cannot replace. Android 10 and older
are open to StrandHogg, where another app shows its own screen in place of yours.
Your app needs at least the same minimum, or it does not build:

- Android: `minSdk = 30` in `android/app/build.gradle.kts`.
- iOS: a deployment target of 18.0 in Xcode, and `platform :ios, '18.0'` in the
  `Podfile` if you have one.

A recent version can still lack the latest security updates.

## Start here

This is enough for most apps:

```dart
import 'package:app_security_handler/app_security_handler.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  // 1. Before everything else: describe your app.
  AppSecurityHandler.instance.configure(SecurityConfig(
    mode: SecurityMode.fromBuild, // Open while you develop, see "Builds for testers"
    androidPackageName: 'com.example.app',
    androidCertificateHashes: ['<base64 SHA-256 of the signing certificate>'],
    iosBundleIds: ['com.example.app'],
    iosTeamId: 'A1B2C3D4E5',
  ));
  runApp(MaterialApp(
    // 2. Close the app on a dangerous device.
    builder: (context, child) => SecurityGate(
      lockOn: const {
        SecurityThreat.root,
        SecurityThreat.hooks,
        SecurityThreat.appIntegrity,
      },
      lockedBuilder: (context, threats) => const BlockedPage(),
      child: child!,
    ),
    home: const HomePage(),
  ));
}

// 3. Protect the screen while a sensitive page is open.
const SensitivePage(child: PaymentPage());
```

In debug builds the console tells you about a check that misses its values. Everything below
is optional:

| You want to | Read |
|---|---|
| Give a build to testers | [Builds for testers](#builds-for-testers) |
| Choose what is checked | [Optional checks](#optional-checks) |
| React to a result yourself | [All checks in one stream](#all-checks-in-one-stream) |
| Protect the connection | [Certificate pinning](#certificate-pinning) |
| Let your server decide | [Server verification](#server-verification-optional) |
| See a whole app | [A complete example](#a-complete-example) |

## Usage

```dart
import 'package:app_security_handler/app_security_handler.dart';

final security = AppSecurityHandler.instance;

// Check once.
final status = await security.checkVpn();
if (status.state == VpnState.active) {
  print(status.interfaces); // For example [utun4]
}

// Follow changes. The first listener also gets the current status.
final subscription = security.onVpnChanged.listen((status) {
  print(status.state);
});
```

`VpnState` is `active`, `inactive` or `unknown`. `unknown` means the check could
not run, so do not treat it as "no VPN". On iOS this can happen while the device
is offline.

`onVpnChanged` also checks again each time the app returns from the background.
If the user leaves the app, turns on a VPN and comes back, you get the new
status without adding your own lifecycle code.

### Builds for testers

A release build can lock testers out, because they use emulators, rooted phones and APK
files. Let the build decide:

```dart
security.configure(SecurityConfig(mode: SecurityMode.fromBuild));
```

| Build | Mode |
|---|---|
| `flutter run` | `testing` |
| `flutter build apk --release --dart-define=SECURITY_MODE=testing` | `testing` |
| `flutter build appbundle --release` | `production` |
| `flutter run --dart-define=SECURITY_MODE=production` | `production` |

| | `production` | `testing` |
|---|---|---|
| Checks, streams and reports | Work | Work the same |
| `SecurityGate` | Locks | Never locks |
| Blocking screenshots, recording, overlays, touches, screen control and keyboards, and the app switcher cover | Works | Stays off, and the result is false |
| `pinnedHttpClient` and `copySensitive` | Work | Work the same |

For your own rules, such as refusing a payment, ask `security.mode`. Without `mode`,
every build is `production`.

> [!WARNING]
> Never publish a `testing` build. The mode is fixed when you build, so nobody can switch
> it in the app, but such an APK has no protection. Use another server or application ID
> for testers, so that their build cannot reach real accounts.

### A complete example

[example/lib/secure_app.dart](example/lib/secure_app.dart) is a small payment app that uses
the package from start to end. It shows an order that works for most apps:

| Step | What | Why |
|---|---|---|
| 1 | `configure` before anything else | The checks need to know your app |
| 2 | `onSecurityEvent` and `startReporting` | Your pages and your server see what was found |
| 3 | `SecurityGate` for root, hooks and a changed app | Close the app only for what honest users almost never have |
| 4 | A warning for a proxy, an unknown keyboard or a call | Honest users have these too |
| 5 | `SensitivePage` around sensitive pages only | Its protections get in the way of normal use |
| 6 | `checkThreat` again before a payment | An earlier result can be old |
| 7 | `pinnedHttpClient` for every request | Stops the interception that step 4 only reports |

Sign-in, the storage of the token and the checks on the server are marked with `TODO`: they
are [your app's part](#what-your-app-has-to-do).

### Passcode

`onPasscode` tells you whether the device has a passcode, PIN, pattern or
password. It is optional: nothing is checked until you listen.

```dart
final subscription = security.onPasscode.listen((status) {
  if (status == PasscodeStatus.notSet) {
    // Anyone holding the device can open it.
  }
});

// Or check once.
final status = await security.checkPasscode();
```

`PasscodeStatus` is `enabled`, `notSet` or `unknown`. The first listener gets
the current status. Android and iOS do not announce passcode changes, so the
package checks again each time the app returns from the background. The user is
never asked to authenticate.

### Developer mode

`onDevMode` tells you whether the developer options are on. It is optional:
nothing is checked until you listen.

```dart
final subscription = security.onDevMode.listen((status) {
  if (status == DevModeStatus.enabled) {
    // Warn the user or log it.
  }
});

// Or check once.
final status = await security.checkDevMode();
```

`DevModeStatus` is `enabled`, `disabled` or `unknown`. The package checks again
each time the app returns from the background.

On iOS the status is always `unknown`. iOS has a Developer Mode,
but Apple has no public API that tells an app about it.

### Screenshots

`onScreenshot` tells you that the user took a screenshot of your app.
`setScreenshotBlocking` stops screenshots and screen recording on Android, and on
iOS if you accept an undocumented method.

```dart
final subscription = security.onScreenshot.listen((event) {
  switch (event) {
    case ScreenshotEvent.taken:
      // Warn the user or log it.
    case ScreenshotEvent.unsupported:
      // Older than Android 14: you will not hear about screenshots.
  }
});

// On a sensitive screen. Without iosSecureField, nothing is blocked on iOS and
// the result is false there.
final blocked = await security.setScreenshotBlocking(
  enabled: true,
  iosSecureField: true,
);

// When the user leaves it.
await security.setScreenshotBlocking(enabled: false);
```

| Platform | Detect | Block |
|---|---|---|
| Android 14 and later | Yes | Yes |
| Android 11 to 13 | `unsupported` | Yes |
| iOS | Yes | Only with `iosSecureField: true` |

`iosSecureField` draws the app inside a secure text field, which iOS leaves out
of screenshots and recordings. The user still sees the app. Apple does not
document this use, so an iOS update can stop it without an error, and App Review
could object. Test it on a real device with each new iOS version. If you only
want public APIs, leave it out and use `setScreenRecordingCover`.

### Screen recording

`onScreenRecording` tells you whether the app is being recorded.
`setScreenRecordingCover` puts a black window over the app on iOS during a
recording. On Android, `setScreenshotBlocking` makes the recording black, and
the user still sees the app.

```dart
final subscription = security.onScreenRecording.listen((status) {
  switch (status) {
    case ScreenRecordingStatus.recording:
      // Warn the user, pause the video or log it.
    case ScreenRecordingStatus.notRecording:
      // Nothing is captured now.
    case ScreenRecordingStatus.unsupported:
      // Older than Android 15: you will not hear about recordings.
  }
});

// On a sensitive screen, such as a PDF.
await security.setScreenshotBlocking(enabled: true);   // Android
await security.setScreenRecordingCover(enabled: true); // iOS

// When the user leaves it.
await security.setScreenshotBlocking(enabled: false);
await security.setScreenRecordingCover(enabled: false);
```

Every new listener gets the current status first. The cover works without a
listener.

| Platform | Detect | Black recording |
|---|---|---|
| Android 15 and later | Yes | Yes, with `setScreenshotBlocking` |
| Android 11 to 14 | `unsupported` | Yes, with `setScreenshotBlocking` |
| iOS | Yes | Yes, with `setScreenRecordingCover`, or `setScreenshotBlocking` with `iosSecureField` |

### Threats

Every check, also the ones above, shares three methods. You
[choose which ones run](#optional-checks):

```dart
security.configure(SecurityConfig(
  androidPackageName: 'com.example.app',
  androidCertificateHashes: ['<base64 SHA-256 of the signing certificate>'],
  iosBundleIds: ['com.example.app'],
  iosTeamId: 'A1B2C3D4E5',
  trustedTime: () => api.serverTime(), // Optional
));

// Every check. Completes when all of them have finished.
final threats = await security.checkAllThreats();

// One check, for example before a payment.
final root = await security.checkThreat(SecurityThreat.root);
if (root.state == ThreatState.detected) {
  log(root.details); // For example [app:com.topjohnwu.magisk]
}

// Follow one check. It checks again when the app returns from the background.
security.onThreat(SecurityThreat.hooks).listen((status) {});
```

`onThreat`, `onVpnChanged`, `onPasscode` and `onDevMode` check again each time the
app returns from the background, as long as someone listens. You do not need your
own `AppLifecycleListener`. While the app is open, the threats that can change then are
also checked every 30 seconds, see [optional checks](#optional-checks). To follow
everything at once, see
[all checks in one stream](#all-checks-in-one-stream).

Only changes are reported. `locationSpoofing` reads the last known location, so it
stays `detected` after the fake GPS app stops, until the device gets a real
location.

`ThreatState` is `detected`, `notDetected` or `unknown`. `unknown` means that the
check could not run, so do not treat it as safe. `details` says why.

| `SecurityThreat` | Android | iOS | Needs |
|---|---|---|---|
| `root` | Yes | Yes (jailbreak) | |
| `hooks` | Yes | Yes | |
| `debugger` | Yes | Yes | |
| `emulator` | Yes | Yes | |
| `appIntegrity` | Yes | Yes | `configure` |
| `unofficialStore` | Yes | Yes | `androidStores` for stores besides Google Play |
| `secureHardwareMissing` | Yes | Yes | |
| `deviceBinding` | Yes | Yes | `threats` |
| `deviceIdChanged` | `unknown` | Yes | `threats` |
| `timeSpoofing` | Android 13+, or `trustedTime` | `trustedTime` | |
| `obfuscationIssues` | Dart and R8 | Dart | `threats` |
| `adb` | Yes | `unknown` | |
| `multiInstance` | Yes | `unknown` | |
| `unsecureWifi` | Android 12+ | `unknown` | |
| `locationSpoofing` | Yes | Yes | The location permission, which the package never asks for |
| `automation` | Yes | `unknown` | |
| `bootloader` | Yes | `unknown` | Hardware key attestation and the `INTERNET` permission |
| `untrustedAccessibility` | Yes | `unknown` | `threats` |
| `biometricsChanged` | Yes | Yes | `threats`, and an enrolled fingerprint or face |
| `outdatedSystem` | Yes | Yes | `threats` and a minimum |
| `insecureSettings` | Yes | Yes | `threats` |
| `trafficInterception` | Proxy and added certificates | Proxy | `threats` |
| `untrustedKeyboard` | Yes | `unknown`, see [keyboards](#keyboards-optional) | `threats` |
| `vpn` | Yes | Yes | |
| `passcodeNotSet` | Yes | Yes | |
| `devMode` | Yes | `unknown` | |
| `screenshot` | Android 14+ | Yes | `onThreat` or `onSecurityEvent` |
| `screenRecording` | Android 15+ | Yes | `onThreat` or `onSecurityEvent` |
| `ongoingCall` | Yes | `unknown` | `onThreat` or `onSecurityEvent` |

The last six are the same checks as `checkVpn`, `checkPasscode`, `checkDevMode`,
`onScreenshot`, `onScreenRecording` and `onOngoingCall`, which keep working.

Checks that need `threats` are not in `checkAllThreats` and `onSecurityEvent` until you
[choose them](#optional-checks).

The certificate hash is the one that signs the app users get. With Play App
Signing, copy it from the Play Console and convert it:

```bash
echo "<SHA-256 fingerprint AA:BB:...>" | xxd -r -p | base64
```

`deviceBinding` and `deviceIdChanged` compare with the first check, and stay
`detected` until you call `trustCurrentDevice()`. Do so after the user has signed
in again. Honest users cause them too, with a new phone or a reinstall.

### Optional checks

`threats` is the one list of what `checkAllThreats`, `onSecurityEvent` and
`startReporting` run. What is not in it does not run, and is not sent:

```dart
// Only these two.
security.configure(SecurityConfig(
  threats: {SecurityThreat.root, SecurityThreat.vpn},
));
```

Or start from the default, leave out what you do not want, and add the ones that are off:

```dart
security.configure(SecurityConfig(
  threats: {
    ...SecurityThreat.standard, // The default
    SecurityThreat.untrustedAccessibility,
    SecurityThreat.biometricsChanged,
    SecurityThreat.outdatedSystem,
    SecurityThreat.deviceBinding,
    SecurityThreat.deviceIdChanged,
    SecurityThreat.obfuscationIssues,
    SecurityThreat.insecureSettings,
    SecurityThreat.trafficInterception,
    SecurityThreat.untrustedKeyboard,
  }..remove(SecurityThreat.emulator),

  // For outdatedSystem. Set only what you need.
  minimumAndroidSdk: 34,
  minimumAndroidSecurityPatch: DateTime(2025),
  minimumIosVersion: '18.7',

  // For untrustedAccessibility: apps to accept from any source.
  trustedAccessibilityApps: ['com.example.reader'],

  // For untrustedKeyboard: keyboards to accept from any source.
  trustedKeyboards: ['com.example.keyboard'],

  // Check again while the app is open. Every 30 seconds by default, null for never.
  recheckInterval: const Duration(seconds: 10),
));
```

`checkThreat` and `onThreat` run any check you ask for, also one that is not in
`threats`.

`recheckInterval` repeats only root, hooks, debugger, ADB, Wi-Fi, location, automation,
traffic interception, keyboard and accessibility services, only while someone listens and
the app is open. The hook check reads the app's code in memory, so do not repeat it every second
or two.

`biometricsChanged` stays `detected` until you call `trustCurrentDevice()`. Ask the user
to sign in again first.

#### Settings of your app

`insecureSettings` looks at the settings of your finished app, with what other packages
added to them. It is about your build and not about the user, so use it while you
develop or in a test, and do not lock the app because of it:

```dart
final settings = await security.checkThreat(SecurityThreat.insecureSettings);
assert(settings.state != ThreatState.detected, '${settings.details}');
```

| `details` | Platform | Meaning | Fix |
|---|---|---|---|
| `backup` | Android | The app's data can be in a backup | `android:allowBackup="false"` |
| `http` | Both | Plain http is allowed everywhere | Remove `usesCleartextTraffic` or `cleartextTrafficPermitted`, or `NSAllowsArbitraryLoads` on iOS |
| `http:web`, `http:media`, `http:<domain>` | iOS | Plain http is allowed in web views, for media or for a domain | Remove the exception |
| `exported:<class>` | Android | Every other app can open this part of yours | `android:exported="false"`, or a permission |
| `fileSharing` | iOS | A computer can read the app's Documents folder | Remove `UIFileSharingEnabled` |

If you need a setting, copy its text to `acceptedSettings` in `SecurityConfig`, for example
`acceptedSettings: ['backup']` if you exclude your secrets from the backup with
`dataExtractionRules`.

### All checks in one stream

`onSecurityEvent` reports every check in `threats`. By default that includes VPN, passcode,
developer mode, screenshots, screen recording and calls:

```dart
security.onSecurityEvent.listen(
  (event) {
    if (event.state == ThreatState.detected) {
      log('${event.name} detected'); // For example "root detected"
    }
  },
  onError: (Object error) => log('A check failed: $error'),
);
```

Every new listener first gets the current results, one by one as the checks finish,
and then only changes. `event.state` is `detected`, `notDetected` or `unknown` for
every check. For the details, use the type:

```dart
switch (event) {
  case ThreatEvent(threat: SecurityThreat.root, :final status):
    log(status.details);
  case VpnEvent(:final status):
    log(status.interfaces);
  default:
}
```

`passcodeNotSet` is `detected` when the device has no passcode. The malware scan is
not in the stream, because it needs your rules. With `screenshot` in `threats`, Android 14
and later tell the user about each screenshot that the app detected it.

### Server verification (optional)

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
your server has to do are in [doc/server_verification.md](doc/server_verification.md).

### Malware scan (Android)

```dart
final scan = await security.scanForMalware(MalwareRules(
  blockedPackages: {'com.example.malware'},
  trustedInstallers: {'com.android.vending'},
  signals: MalwareRules.bankingTrojanSignals,
));
for (final app in scan.apps) {
  if (app.reasons.contains(MalwareReason.signals)) {
    print('${app.packageName} can do too much: ${app.signals}');
  }
}
```

`signals` looks at what an app can do right now, and reports it only when it can do several
things that banking trojans need together:

| Signal | The app |
|---|---|
| `accessibility` | Has its accessibility service on: it can read the screen and tap |
| `overlay` | May draw over other apps |
| `sms` | May read or receive text messages |
| `notifications` | May read notifications |
| `deviceAdmin` | Is a device admin |
| `installsApps` | May install other apps |

`bankingTrojanSignals` is a start, and you can write your own sets. With `trustedInstallers`,
apps from those stores are left out, and every other app is also reported as
`untrustedInstaller`, which alone does not mean much. Honest apps can match too, so tell
the user what you found instead of calling it malware.

The package has no list of malware: you supply the rules. Android 11 and later
hide apps from yours. The package's manifest makes the ones with an icon in the
launcher visible, and those with an accessibility service, a notification listener or a
device admin. Malware without any of these stays hidden: list the package names you look for
under `<queries>` in your manifest, or add `QUERY_ALL_PACKAGES`, which Google Play
only accepts for some kinds of app. `scan.sawAllApps` is false without that
permission, because apps may be hidden.

### Lock the app (optional)

`SecurityGate` shows your own screen instead of the app while one of the threats you
choose is detected. Nothing is locked without it.

```dart
MaterialApp(
  builder: (context, child) => SecurityGate(
    lockOn: const {SecurityThreat.root, SecurityThreat.hooks},
    lockedBuilder: (context, threats) => const BlockedPage(),
    onLocked: (threats) => auth.signOut(), // Optional
    child: child!,
  ),
)
```

The app keeps its state and comes back when the threat is gone. `unknown` neither locks
nor unlocks. A check can be wrong about an honest user, so choose few threats and tell
the user how to reach you.

If you call `configure` later, the gate follows the new values. It cannot lock on `screenshot`,
because a screenshot never ends.

### Sensitive pages (optional)

`SensitivePage` protects the screen while a page is open:

```dart
SensitivePage(
  // Optional. By default ScreenProtection.standard.
  protections: {...ScreenProtection.standard}..remove(ScreenProtection.screenControl),
  child: const PaymentPage(),
)
```

| `ScreenProtection` | Android | iOS | By default |
|---|---|---|---|
| `screenshots` | Yes, recordings too | | Yes |
| `iosScreenshots` | | Yes, not documented by Apple, see [screenshots](#screenshots) | |
| `screenRecording` | Covered by `screenshots` | Black cover | Yes |
| `overlays` | Android 12+ | | Yes |
| `obscuredTouches` | Yes | | Yes |
| `screenControl` | Yes, before Android 14 also for TalkBack | | Yes |
| `thirdPartyKeyboards` | | Yes | Yes |
| `nativeWindows` | Android 10+ | | Yes |
| `appSwitcher` | Android 13+ | Yes | |

Sensitive pages can open each other: a protection stays on until the last page that wants it
closes. The methods below, such as `setScreenshotBlocking`, do the same for the whole app
until you turn them off, and a page never turns off what you turned on with them.

It protects the whole app as long as the widget is in the tree, so also while another page is
on top, or for a tab that is kept alive but not shown.

### Send results to your server (optional)

```dart
final reporting = security.startReporting(SecurityReporter(
  send: (reports) => api.sendReports([for (final r in reports) r.toJson()]),
));

// Later, for example when the user signs out.
await reporting.stop();
```

You send with your own client, so pinning and sign-in are yours. Only the checks in
[`threats`](#optional-checks) are sent, and only `detected` results, unless you pass
`shouldReport`. The default `threats` include calls, screenshots and VPN: leave out what your
server does not need. A report has a random ID, the time, the check
and its state. `includeDetails` adds what was found, which can name apps on the device:
tell your users if you turn it on. Reports wait in memory and are sent again after a
failure, and are lost when the app closes.

### Copy a secret (optional)

```dart
await security.copySensitive(password, clearAfter: const Duration(seconds: 30));
```

Android 13 and later hide the text in the preview, and iOS keeps it off the user's other
devices. It is removed after `clearAfter`, unless something else was copied.

### Keyboards (optional)

A keyboard can read everything that the user types.

```dart
// iOS: only the keyboard of the system works in your app.
await security.setThirdPartyKeyboardBlocking(enabled: true);

// Android: reports a keyboard that is not from the system or a store you trust.
final keyboard = await security.checkThreat(SecurityThreat.untrustedKeyboard);
```

Blocking closes a keyboard that is open. Android does not let an app choose the keyboard, so there it is only reported. Some people
need another keyboard, for their language or because of a disability: block it only on
sensitive screens. For passwords, use `obscureText: true`, and for other private texts
`enableIMEPersonalizedLearning: false`, which asks Android keyboards not to learn from them.

### App switcher (optional)

```dart
final hidden = await security.setAppSwitcherCover(enabled: true);
```

On iOS a black window covers the app while it is not active, which includes the moment
behind a system dialog or Face ID. Android needs version 13. On older versions the result
is false, and `setScreenshotBlocking` hides the picture too.

### Calls and screen control (Android)

```dart
// Fraudsters often keep the victim on the phone during a payment.
security.onOngoingCall.listen((state) {
  if (state != CallState.stopped) {
    // Warn the user.
  }
});

// On a sensitive screen.
await security.setOverlayBlocking(enabled: true);       // Android 12+
await security.setScreenControlBlocking(enabled: true); // Accessibility services
await security.setObscuredTouchBlocking(enabled: true); // Every version

// Extend the blocks above, and screenshot blocking, to native dialogs. Android 10+
await security.setNativeWindowProtection(enabled: true);
```

`setScreenControlBlocking` also hides the app from TalkBack before Android 14, so
turn it off when the user leaves the screen.

`setObscuredTouchBlocking` ignores a touch that passes through a window of another app. A
screen filter app can then make your app stop answering, so use it only on sensitive
screens.

## What your app has to do

This table compares the package with the
[OWASP Mobile Top 10 (2024)](https://owasp.org/www-project-mobile-top-10/):

| Risk | This package | Your app |
|---|---|---|
| M1 Credentials | – | **All of it** |
| M2 Supply chain | Finds a changed signature and an unofficial store | **Check the packages you use** |
| M3 Sign-in and permissions | Finds a missing screen lock and changed biometrics | **Sign-in, and permissions on the server** |
| M4 Input and output | – | **All of it** |
| M5 Communication | Pinning for Dart requests, unsafe Wi-Fi, a proxy and added certificates | **WebViews and native SDKs** |
| M6 Privacy | Hides the screen and copied secrets, and finds or blocks other keyboards | **What you collect, log and share** |
| M7 Binary protection | Root, hooks, debugger, emulator and signature | Build with `--obfuscate`, and let your server decide |
| M8 Configuration | `insecureSettings`, `debugger` and `adb` | **Fix what they find** |
| M9 Data storage | Finds missing secure hardware | **Encrypt what you store** |
| M10 Cryptography | – | **All of it** |

> [!WARNING]
> The device has a part too. The package can tell you that the system is old, that there is
> no screen lock or that the device is rooted, but it cannot fix that. Only the user, or
> the maker of the device, can.

### Packages that can help

These are suggestions and not part of this package. We do not test or maintain them, so
check their license, their latest version and their open issues before you use one.

| For | Flutter | Android | iOS |
|---|---|---|---|
| M1, M3: sign-in without keeping a password | [flutter_appauth](https://pub.dev/packages/flutter_appauth), [passkeys](https://pub.dev/packages/passkeys) | [AppAuth](https://github.com/openid/AppAuth-Android), Credential Manager | [AppAuth](https://github.com/openid/AppAuth-iOS), AuthenticationServices |
| M3: ask for a fingerprint or face | [local_auth](https://pub.dev/packages/local_auth) | `BiometricPrompt` | `LocalAuthentication` |
| M2: known holes in your packages | [`dart pub outdated`](https://dart.dev/tools/pub/cmd/pub-outdated), [OSV-Scanner](https://google.github.io/osv-scanner/) | OSV-Scanner | OSV-Scanner |
| M4: check forms | [formz](https://pub.dev/packages/formz) | – | – |
| M4: database queries without injection | [drift](https://pub.dev/packages/drift) | Room | GRDB |
| M5: pin WebViews and native SDKs | – | [Network Security Config](https://developer.android.com/privacy-and-security/security-config) | [`NSPinnedDomains`](https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity/nspinneddomains) |
| M6: ask for permissions | [permission_handler](https://pub.dev/packages/permission_handler), [app_tracking_transparency](https://pub.dev/packages/app_tracking_transparency) | Activity Result API | [Privacy manifest](https://developer.apple.com/documentation/bundleresources/privacy-manifest-files) |
| M9: tokens and other small secrets | [flutter_secure_storage](https://pub.dev/packages/flutter_secure_storage) | [Android Keystore](https://developer.android.com/privacy-and-security/keystore) | [Keychain](https://developer.apple.com/documentation/security/keychain-services), [Valet](https://github.com/square/Valet) |
| M9: an encrypted database | [sqlite3](https://pub.dev/packages/sqlite3) with `source: sqlite3mc` | [SQLCipher](https://github.com/sqlcipher/sqlcipher-android) | SQLCipher |
| M10: encryption | [cryptography](https://pub.dev/packages/cryptography) | [Tink](https://developers.google.com/tink) | [CryptoKit](https://developer.apple.com/documentation/cryptokit) |

Two that older guides still name are no longer a good choice: Android's
`EncryptedSharedPreferences` is deprecated, and `sqlcipher_flutter_libs` has ended in favor
of `sqlite3` 3.x.

### Rules that no package can follow for you

- Never put an API secret or a private key in the app. Anyone can take it out, also with
  `--obfuscate`.
- Check every permission and every input again on the server. A changed app can send
  anything.
- Do not keep the user's password. Keep a token that expires and that the server can revoke.
- Do not write tokens or personal data to logs, analytics or crash reports.
- Collect only what you need, tell the user why, and let them delete it.
- Do not invent your own encryption, and never put its key in the code.

For a full list, use the [OWASP MASVS](https://mas.owasp.org/MASVS/).

## Limits

Treat the result as a risk signal, not proof. Log it on your server with other
signals instead of blocking the user on it alone.

- A VPN on the router cannot be seen from the device.
- On Android, a VPN that the user set to exclude your app is not reported.
- On iOS, `__SCOPED__` is not documented by Apple and may change.
- On iOS, a tunnel opened for another reason, such as a local ad blocker, is
  reported as a VPN.
- The iOS Simulator uses the Mac's network. Test on a real device.
- A passcode that is set can still be weak. The check cannot see its length or
  type.
- The iOS Simulator has no passcode setting. Test the passcode check on a real
  device.
- Developer mode does not mean that the device is attacked: developers use their
  own phones too. It also does not tell you whether USB debugging is on.
- A screenshot is reported after it is taken, without the image.
- While blocking is on, Android 14 or later can still report `taken` for an
  attempt, although the image does not show your app.
- On Android, only screenshots taken with the hardware buttons are reported, and
  Android tells the user that your app detected it.
- `onScreenshot` does not report screen recording. Use `onScreenRecording`.
- On iOS, mirroring such as AirPlay counts as a recording, so the cover also
  appears then.
- On iOS, the cover closes the keyboard when it appears.
- On iOS, the user sees the black cover too, the first moment of a recording can
  still show the content, and the cover does not block screenshots.
- On iOS, `iosSecureField` does not cover the keyboard or windows above the app,
  such as those of other plugins.
- A file that the user opens in or shares with another app is not protected.
- Screenshot blocking covers the Flutter activity. Dialogs and activities opened by
  other plugins need `setNativeWindowProtection` too.
- Tools that hide root, a jailbreak or Frida can defeat these checks. For strong
  proof, use [server verification](#server-verification-optional) too.
- `code:` in the details of `hooks` means that code in memory differs from its file,
  for example `code:libc.so`. That finds hooks of tools without a known name. A tool
  in the kernel can hide the change.
- `table:` and `method:` in the details of `hooks` mean that a function now leads to
  other code, for example `method:File.exists`. Only some Java and Objective-C
  methods are watched. An SDK in your app that hooks functions can cause this too.
- On iOS, `code:generated` is only reported together with another finding, because
  iOS itself can make code in memory.
- `changedCodeAllowed` in the details of `debugger` on iOS means that iOS accepts
  changed code in the app. A debugger causes that, and so do many jailbreaks.
- `apk:` in the details of `appIntegrity` is a certificate read from the APK file, and
  `signature:` is the team in the signature of the iOS app.
- The iOS checks for TrollStore, hidden files and libraries, and a writable system
  volume have not been tested on a real device with a jailbreak or TrollStore.
- Some SDKs change system code themselves, for example to measure performance, and a
  native debugger does so for breakpoints. Test your release build on real devices
  before you block users because of `code:`. On iOS it has only been tested in the
  Simulator.
- On Android the files are read with direct system calls, so hooks of Java and libc
  do not hide them. On 32-bit devices the calls go through libc. This part is C++, so
  building your app needs the Android NDK and CMake.
- Frida's port is only checked on Android if your app has the `INTERNET`
  permission. Another program could use the same port.
- `bootloader` is `detected` with `revokedKey` when the device's attestation key is
  on Google's list of revoked keys, which fakes often use. Makers can share a key
  between many devices, so an honest device can have one too. A stolen key that
  Google does not know yet passes. Systems signed by others, such as GrapheneOS,
  are reported as `selfSignedSystem`.
- For that list, `bootloader` downloads a public file from
  `android.googleapis.com` at most once a day, and only if the rest of the check
  is clean. Nothing about the user or device is in the request. It needs your app
  to have the `INTERNET` permission. Without a list from the last seven days, the
  result is `unknown` with `noRevocationList`.
- `adb` and developer mode are `unknown` instead of off on Android 17, which can
  hide these settings from apps.
- `unsecureWifi` is `unknown` while a VPN is running.
- `multiInstance` finds apps that run others inside themselves, and Xiaomi-style
  clones. It does not report work profiles or other users.
- `automation` reports that Appium is installed, not that it is in use now.
- `emulator` also reports Google Play Games on PC, which honest users play on. If your
  app supports it, leave `emulator` out of the threats that lock the app.
- On iOS, the team ID is read from the app's own signature. If that cannot be read, it
  comes from the Keychain group, where some old apps have another prefix.
- `root` is `unknown` for an iOS app on a Mac, which has files that only a jailbreak has
  on an iPhone.
- On iOS, apps from an alternative marketplace in the EU are not reported by
  `unofficialStore`, and `deviceIdChanged` can also change with test builds.
- `root` and `unofficialStore` are `unknown` in the iOS Simulator.
- `biometricsChanged` compares with its first check, so it cannot see an earlier change.
  On Android it only sees strong (class 3) biometrics, and removing one of several does
  not count. On iOS it does, but Apple says a major iOS update can rarely look like a
  change too.
- `untrustedAccessibility` also reports an honest app that was not installed from a
  store. It cannot see malware that came from the store or with the system.
- `scanForMalware` compares what Android says about other apps. It does not read their code
  or memory, and with `trustedInstallers` it does not judge apps from those stores. New
  malware often changes its name, file and certificate, so block lists alone miss it.
- Many honest devices no longer get updates. Set the minimum for `outdatedSystem` low.
- With `setNativeWindowProtection`, a dialog is open for a moment before it is protected.
  Popups that never take the focus are not covered.
- On Android, `copySensitive` cannot remove the text while the app is in the background.
  It does so when the user returns, and not at all if the app was closed.
- `trafficInterception` only tells you that someone could read the traffic. Companies,
  schools and some ad blockers use a proxy or a certificate too. To stop it, use
  [certificate pinning](#certificate-pinning).
- `trafficInterception` does not see a proxy on the router or in a VPN, and on iOS not a
  certificate that the user added. A certificate that was mounted over those of Android is
  reported by `root` instead, as `mount:cacerts`.
- `untrustedKeyboard` trusts every keyboard from the store and the system, and those can
  send what is typed to their maker too.
- `insecureSettings` does not see which files a backup leaves out, or http that Android
  allows for single domains. An exported part can be safe if it checks its callers.
- The http settings do not apply to Dart's `HttpClient`, which can always use plain http.
  [`pinnedHttpClient`](#certificate-pinning) refuses it.
- Nothing can stop someone from photographing the screen with another device.

## Certificate pinning

`pinnedHttpClient` returns a `dart:io` `HttpClient` that checks the server
before it sends any request data. The normal certificate checks still run. There
are two ways to pin, and you choose one for each host:

| Your certificate | Use | What is checked |
|---|---|---|
| You hold the server's private key, including a custom certificate you uploaded to a CDN | `pins` | The server's own key |
| A CDN such as Cloudflare creates and renews it | `authorities` | Who issued the certificate |

```dart
HttpClient createClient() => AppSecurityHandler.pinnedHttpClient(
  pins: {
    'api.example.com': {'<current pin>', '<backup pin>'},
  },
  authorities: {
    'cdn.example.com': cdnRootsPem,
  },
);

// dio
final dio = Dio()
  ..httpClientAdapter = IOHttpClientAdapter(createHttpClient: createClient);

// Retrofit uses the same dio
final api = ApiService(dio);

// package:http
final client = IOClient(createClient());
```

Both are optional. Leave them out, or pass null, to get an ordinary
`HttpClient`. A host in both maps must pass both checks.

A blocked connection throws a `HandshakeException`. It is the subclass
`CertificatePinningException` when the key does not match or the host is not
listed. In dio it is the `error` of the `DioException`.

### `pins`: your own key

Run this from a network you trust, without a proxy:

```bash
echo | openssl s_client -connect api.example.com:443 -servername api.example.com 2>/dev/null | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64
```

For the backup pin, create a second private key, keep it offline, and hash it:

```bash
openssl pkey -in backup_key.pem -pubout -outform der | openssl dgst -sha256 -binary | openssl base64
```

Pins are not secret. Private keys are: never put one in the app.

### `authorities`: Cloudflare or another CDN

The CDN can change the key at any renewal, so a pin on the key would lock out
your users. Accept the root certificates of its authorities instead. Put them in
one PEM file, one after the other, and load it as an asset:

```dart
final cdnRootsPem = await rootBundle.loadString('assets/cdn_roots.pem');
```

Include every current root, both RSA and ECDSA, of every authority the CDN can
use, not only the one your host uses today. Each authority can have several. For
Cloudflare the authorities are:

- [Let's Encrypt](https://letsencrypt.org/certificates/)
- [Google Trust Services](https://pki.goog/)
- SSL.com
- Sectigo, for backup certificates

Check Cloudflare's
[current list](https://developers.cloudflare.com/ssl/reference/certificate-authorities/)
before each release. Cloudflare says not to use that list for pinning, so
`authorities` is a trade-off it does not support: if it moves to an authority
that is not in your app, your users are locked out until they update. The way it
[recommends](https://developers.cloudflare.com/ssl/reference/certificate-pinning/)
is to upload a custom certificate, reuse its key on renewal, and pin that key
with `pins`.

This check is weaker than `pins`: a certificate that a listed authority issues
to someone else for your host would be accepted. It still blocks certificates
added to the device, such as those of Charles or Burp.

### Before you turn it on

- With `pins`, if the key changes and no pin matches, every installed app stops
  connecting until it is updated. Reuse the key when you renew the certificate.
- With either map set, the client blocks plain http, hosts that are not listed,
  and proxies. Users on networks that require a proxy cannot connect.
- It covers only requests made with this client. WebViews, native SDKs and
  `Image.network` are not covered. Flutter web is not supported.
- Someone who controls the device can remove the check from the app.

## How it works

[doc/how_it_works.md](doc/how_it_works.md) has the method behind each check, the permissions
that the package adds, and how to add a check.

## Credits

These projects gave us ideas. The code here was written for this package, and none of
theirs is included. They are not affiliated with it and do not endorse it.

| Project | License | What it inspired |
|---|---|---|
| [freeRASP](https://github.com/talsec/Free-RASP-Flutter) by Talsec | MIT, with its own terms for the closed parts | The list of threats to check, the VPN checks and the rules of the malware scan |
| [Kaisel](https://github.com/0xdhanesh/Kaisel) | MIT | iOS: replaced functions, hidden libraries and files, Frida's threads and changed code signing flags |
| [DetectFrida](https://github.com/darvincisec/DetectFrida) | MIT | Android: comparing code in memory with its file |
| [Duck Detector](https://github.com/eltavine/Duck-Detector-Refactoring) | Apache 2.0 | Android: replaced Java methods and function tables |
| [Detect-Any](https://github.com/lotty520/Detect-Any) | Apache 2.0 | Android: certificates mounted over those of the system |
| [Rootect](https://github.com/SloMR/Rootect) | Apache 2.0 | Android: reading the signature from the APK file |
| [Securify](https://github.com/RabehX/Securify) | GPL-3.0 | Android: revoked attestation keys, and Play Integrity |
| [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) | GPL-3.0 | Android: closing gaps that its Frida scripts use |

The package also uses these libraries, which keep their own licenses:

- [crypto](https://pub.dev/packages/crypto) by the Dart team: BSD 3-Clause.
- [Play Integrity](https://developer.android.com/google/play/integrity/overview#tos) by
  Google, on Android: not open source, under Google's terms of service.

## License

Copyright (C) 2026 gen2-eslam

This package is open source under the
[Mozilla Public License, version 2.0](LICENSE) (`MPL-2.0`). It comes without any warranty.
In short, and the license text is what counts:

- You may use it in any app, also a closed-source or paid one. The code of your app stays
  yours.
- If you change files of this package and give the result to others, you must publish those
  files under the MPL 2.0.
- If you give others an app that contains it, tell them that it does and where to get the
  package's source code, for example on your page with open source licenses.
- You must keep the copyright and license notices.

Version 1.3.0 was released under the GPL 3.0. The MPL 2.0 applies from version 1.3.1.
