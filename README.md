# app_security_handler

Runtime security checks for Flutter apps. It detects a running VPN and
a missing screen lock on Android and iOS, and developer mode on Android. It reports screenshots, and it can pin your server's
certificate key. Every feature is optional: nothing runs until you use it.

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

Twenty more checks share three methods. Three of them are [optional](#optional-checks):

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
own `AppLifecycleListener`. To follow everything at once, see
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
| `deviceBinding` | Yes | Yes | |
| `deviceIdChanged` | `unknown` | Yes | |
| `timeSpoofing` | Android 13+, or `trustedTime` | `trustedTime` | |
| `obfuscationIssues` | Dart and R8 | Dart | |
| `adb` | Yes | `unknown` | |
| `multiInstance` | Yes | `unknown` | |
| `unsecureWifi` | Android 12+ | `unknown` | |
| `locationSpoofing` | Yes | Yes | The location permission, which the package never asks for |
| `automation` | Yes | `unknown` | |
| `bootloader` | Yes | `unknown` | Hardware key attestation and the `INTERNET` permission |
| `untrustedAccessibility` | Yes | `unknown` | `threats` |
| `biometricsChanged` | Yes | Yes | `threats`, and an enrolled fingerprint or face |
| `outdatedSystem` | Yes | Yes | `threats` and a minimum |

The certificate hash is the one that signs the app users get. With Play App
Signing, copy it from the Play Console and convert it:

```bash
echo "<SHA-256 fingerprint AA:BB:...>" | xxd -r -p | base64
```

`deviceBinding` and `deviceIdChanged` compare with the first check, and stay
`detected` until you call `trustCurrentDevice()`. Do so after the user has signed
in again.

### Optional checks

You choose what `checkAllThreats` and `onSecurityEvent` run. Leave out any check you
do not want, and add the ones that are off by default:

```dart
security.configure(SecurityConfig(
  threats: {
    ...SecurityThreat.standard, // The default
    SecurityThreat.untrustedAccessibility,
    SecurityThreat.biometricsChanged,
    SecurityThreat.outdatedSystem,
  }..remove(SecurityThreat.emulator),

  // For outdatedSystem. Set only what you need.
  minimumAndroidSdk: 34,
  minimumAndroidSecurityPatch: DateTime(2025),
  minimumIosVersion: '18.7',

  // For untrustedAccessibility: apps to accept from any source.
  trustedAccessibilityApps: ['com.example.reader'],

  // Check again while the app is open. Off by default.
  recheckInterval: const Duration(seconds: 30),
));
```

`checkThreat` and `onThreat` run any check you ask for, also one that is not in
`threats`.

`recheckInterval` repeats only root, hooks, debugger, ADB, Wi-Fi, location, automation
and accessibility services, only while someone listens and the app is open. The hook
check reads the app's code in memory, so do not repeat it every second or two.

`biometricsChanged` stays `detected` until you call `trustCurrentDevice()`. Ask the user
to sign in again first.

### All checks in one stream

`onSecurityEvent` reports every threat, VPN, passcode, developer mode, screenshots,
screen recording and, on Android, calls:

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
not in the stream, because it needs your rules. While you listen, Android 14 and later
tell the user about each screenshot that the app detected it.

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
  grantedPermissions: [
    {'android.permission.READ_SMS', 'android.permission.SYSTEM_ALERT_WINDOW'},
  ],
));
for (final app in scan.apps) {
  print('${app.packageName}: ${app.reasons}');
}
```

The package has no list of malware: you supply the rules. Android 11 and later
hide most apps from yours. List the ones you look for under `<queries>` in your
manifest, or add `QUERY_ALL_PACKAGES`, which Google Play only accepts for some
kinds of app. `scan.sawAllApps` tells you whether anything was hidden.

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

### Send results to your server (optional)

```dart
final reporting = security.startReporting(SecurityReporter(
  send: (reports) => api.sendReports([for (final r in reports) r.toJson()]),
));

// Later, for example when the user signs out.
await reporting.stop();
```

You send with your own client, so pinning and sign-in are yours. Only `detected` results
are sent, unless you pass `shouldReport`. A report has a random ID, the time, the check
and its state. `includeDetails` adds what was found, which can name apps on the device:
tell your users if you turn it on. Reports wait in memory and are sent again after a
failure, and are lost when the app closes.

### Copy a secret (optional)

```dart
await security.copySensitive(password, clearAfter: const Duration(seconds: 30));
```

Android 13 and later hide the text in the preview, and iOS keeps it off the user's other
devices. It is removed after `clearAfter`, unless something else was copied.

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

## How it works

| Check | Platform | Method |
|---|---|---|
| VPN | Android | Checks whether the app's default network has `TRANSPORT_VPN` |
| VPN | iOS | Looks for `utun`, `tun`, `tap`, `ppp` or `ipsec` interfaces in the `__SCOPED__` proxy settings |
| Passcode | Android | Reads `KeyguardManager.isDeviceSecure` |
| Passcode | iOS | Asks `LAContext` whether `deviceOwnerAuthentication` is possible |
| Developer mode | Android | Reads `Settings.Global.DEVELOPMENT_SETTINGS_ENABLED` |
| Screenshots | Android 14+ | `Activity.registerScreenCaptureCallback` |
| Screenshots | iOS | `userDidTakeScreenshotNotification` |
| Screenshot blocking | Android | `FLAG_SECURE` on the activity's window |
| Screenshot blocking | iOS, `iosSecureField` | Moves the window's layer into the layer of a secure `UITextField` |
| Screen recording | Android 15+ | `WindowManager.addScreenRecordingCallback` |
| Screen recording | iOS | `UIScreen.isCaptured` and `capturedDidChangeNotification` |
| Screen recording cover | iOS | A black `UIWindow` above the app |
| Root | Android | `su` files, root apps, build tags, system properties and mounts |
| Jailbreak | iOS | Known files, and writing outside the sandbox |
| Hooks | Both | Code that was changed in memory, loaded libraries and Frida's port, and on Android thread names, open files and Xposed classes |
| Debugger | Both | `TracerPid` and `Debug` on Android, `P_TRACED` on iOS |
| Bootloader | Android | The root of trust in a hardware key attestation, checked up to Google's root and against its list of revoked keys |
| App integrity | Both | The signing certificate on Android, the bundle ID and team ID on iOS |
| Store | Both | The installer on Android, a provisioning profile on iOS |
| Device binding | Both | A hashed Android ID, or a random ID in the iOS Keychain |
| Time | Android 13+ | `SystemClock.currentNetworkTimeClock` |
| Calls | Android | The mode of `AudioManager` |
| Accessibility services | Android | The services that are on, and the store that installed them |
| Biometrics | Android | A key that Android destroys when the enrolled biometrics change |
| Biometrics | iOS | `LAContext.evaluatedPolicyDomainState`, kept in the Keychain |
| Location | iOS | `CLLocationSourceInformation.isSimulatedBySoftware`, without linking Core Location |
| Touches | Android | `View.filterTouchesWhenObscured` |
| Native windows | Android 10+ | `WindowInspector`, each time a window loses the focus |
| App switcher | Android 13+ | `Activity.setRecentsScreenshotEnabled` |
| App switcher | iOS | A black `UIWindow` while the scene is not active |

The Android part adds the `ACCESS_NETWORK_STATE`, `DETECT_SCREEN_CAPTURE`,
`DETECT_SCREEN_RECORDING` and `HIDE_OVERLAY_WINDOWS` permissions, which Android grants without asking the
user. It also adds a `<queries>` entry for accessibility services, even if you do not use
`untrustedAccessibility`.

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
- On iOS, the team ID is read from the Keychain group. Apps created before 2011
  can have another prefix there.
- On iOS, apps from an alternative marketplace in the EU are not reported by
  `unofficialStore`, and `deviceIdChanged` can also change with test builds.
- `root` and `unofficialStore` are `unknown` in the iOS Simulator.
- `biometricsChanged` compares with its first check, so it cannot see an earlier change.
  On Android it only sees strong (class 3) biometrics, and removing one of several does
  not count. On iOS it does, but Apple says a major iOS update can rarely look like a
  change too.
- `untrustedAccessibility` also reports an honest app that was not installed from a
  store. It cannot see malware that came from the store or with the system.
- Many honest devices no longer get updates. Set the minimum for `outdatedSystem` low.
- With `setNativeWindowProtection`, a dialog is open for a moment before it is protected.
  Popups that never take the focus are not covered.
- On Android, `copySensitive` cannot remove the text while the app is in the background.
  It does so when the user returns, and not at all if the app was closed.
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

## Adding a check

Each native check is a class that implements `ThreatDetector` on Android and iOS. Add
the class, register it in `ThreatChecks` on both platforms, and add its name to
`SecurityThreat`. A check that announces changes itself is registered in
`AppSecurityHandlerPlugin` instead.
