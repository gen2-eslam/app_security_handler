# Getting started

From an empty project to an app that checks its device, in five steps.

## 1. Requirements

| | Minimum |
|---|---|
| Android | 11 (API level 30) |
| iOS | 18.0 |
| Dart | 3.13.5, which is part of Flutter 3.47.6 |
| To build for Android | The Android NDK and CMake, because one part is C++ |

Flutter for the web, macOS, Windows and Linux is not supported: the methods throw a
`MissingPluginException` there.

Older versions of Android and iOS miss security fixes that an app cannot replace. Android 10
and older are open to StrandHogg, where another app shows its own screen in place of yours.

## 2. Install

The package is not on pub.dev yet. Add it from GitHub:

```yaml
dependencies:
  app_security_handler:
    git:
      url: https://github.com/gen2-eslam/app_security_handler.git
      ref: main # Or a commit, so that it cannot change under you
```

```bash
flutter pub get
```

## 3. Set up the platforms

**Android**, in `android/app/build.gradle.kts`:

```kotlin
defaultConfig {
    minSdk = 30
}
```

**iOS**: set the deployment target to 18.0 in Xcode, and in the `Podfile` if you have one:

```ruby
platform :ios, '18.0'
```

### Permissions

The package adds these to your Android app. Android grants them without asking the user:

| Permission | For |
|---|---|
| `ACCESS_NETWORK_STATE` | VPN, Wi-Fi and proxy |
| `DETECT_SCREEN_CAPTURE` | `onScreenshot` |
| `DETECT_SCREEN_RECORDING` | `onScreenRecording` |
| `HIDE_OVERLAY_WINDOWS` | `setOverlayBlocking` |

Some checks need a permission that your app must have itself. Without it they are `unknown`
or see less:

| Permission | For |
|---|---|
| `INTERNET` | The list of revoked keys for `bootloader`, and Frida's port for `hooks` |
| Location, on both platforms | `locationSpoofing`. The package never asks the user for it |

## 4. Describe your app

Call `initialize` once, before `runApp`. A repackaged app has another name or another
signature, and the package can only see that if it knows yours:

```dart
import 'package:app_security_handler/app_security_handler.dart';
import 'package:flutter/material.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await AppSecurityHandler.instance.initialize(
    config: SecurityConfig(
      mode: SecurityMode.fromBuild,
      androidPackageName: 'com.example.app',
      androidCertificateHashes: ['<base64 SHA-256 of the signing certificate>'],
      iosBundleIds: ['com.example.app'],
      iosTeamId: 'A1B2C3D4E5',
    ),
    callbacks: SecurityCallbacks(
      onRootDetected: (event) => report('root'),
      onJailbreakDetected: (event) => report('jailbreak'),
      onHookDetected: (event) => report('hook'),
      onError: (error) => debugPrint('$error'),
    ),
  );
  runApp(const MyApp());
}
```

[Start with callbacks](callbacks.md) has every callback and when it is called. If you only want
single checks or streams, call `configure(config)` instead: nothing runs until you ask.

### Where to find the values

| Value | Where |
|---|---|
| `androidPackageName` | `applicationId` in `android/app/build.gradle.kts` |
| `androidCertificateHashes` | See below |
| `iosBundleIds` | *Signing & Capabilities* of the Runner target in Xcode |
| `iosTeamId` | [Membership details](https://developer.apple.com/account) of your Apple developer account |

**With Play App Signing**, Google signs the app that your users get, so use the certificate
of *App signing* in the Play Console and not the one of your upload key. Copy its SHA-256
fingerprint and convert it:

```bash
echo "<SHA-256 fingerprint AA:BB:...>" | xxd -r -p | base64
```

**With your own keystore**:

```bash
keytool -exportcert -alias <alias> -keystore <keystore> | openssl dgst -sha256 -binary | base64
```

A value that is not a SHA-256 hash throws an `ArgumentError` at once, for example the text that
stands in the sample above. You can list more than one, such as the ones of Google Play and of
another store.

## 5. Use the results

Close the app on a dangerous device:

```dart
MaterialApp(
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
)
```

### Wait for the first checks

Without more, the app is visible for the moment that the first checks take. To show another screen
until then, add `verification`:

```dart
SecurityGate(
  lockOn: const {SecurityThreat.root, SecurityThreat.hooks},
  verification: GateVerification(
    builder: (context, progress) => progress.retry == null
        ? const LoadingPage()
        : TryAgainPage(onPressed: progress.retry),
  ),
  lockedBuilder: (context, threats) => const BlockedPage(),
  child: child!,
)
```

- After `timeout`, 10 seconds by default, the app opens without the answers that are missing. A
  threat that is found later still locks it. With `serverVerification`, use a longer time than its
  own `timeout`.
- With `required: {SecurityThreat.hooks}`, the app stays closed until that check gives a clear
  answer, and `progress.retry` runs it again. **An honest user whose device cannot answer does not
  get in**, so use it only where that is better than an open app. With `serverVerification`, a check
  that your server decides also needs your server: `ThreatSource.fallback` is not a clear answer.
- A check that the device does not have is not waited for.
- The app is not built meanwhile, so there is no `Navigator` yet. Do not open a page or a dialog
  from `builder`.

### Keep verifying while the app is open

By default, a required answer is needed once. `continuous` keeps asking for it:

```dart
GateVerification(
  required: const {SecurityThreat.hooks},
  continuous: ContinuousVerification(
    whenLost: GateFailure.close, // Or stayOpen
    maxAge: const Duration(minutes: 15),
    grace: const Duration(minutes: 1),
    onLost: (threats) => report('no answer: $threats'),
  ),
  builder: ...,
)
```

- An answer counts for `maxAge`. Then the check runs again, and asks your server if it decides.
- If there is no clear answer for `grace`, it is lost. You have to choose what happens then:

  | `whenLost` | Good | Bad |
  |---|---|---|
  | `GateFailure.stayOpen` | A tunnel or a server that is down stops nobody | Blocking the check stops nobody either. You only hear of it in `onLost` |
  | `GateFailure.close` | The app is covered without an answer | Honest users are covered too when their network or your server fails |

- The covered app keeps its state, and comes back by itself when the answer does.
- After more than `maxAge` in the background, `close` covers the app until it is verified again.
- It decides only what this app shows. Your server must refuse a request without a fresh verdict by
  itself.

Protect the screen while a sensitive page is open:

```dart
Navigator.of(context).push(
  MaterialPageRoute<void>(
    builder: (_) => const SensitivePage(child: PaymentPage()),
  ),
);
```

Then go on with [the checks](checks.md), or read
[secure_app.dart](../example/lib/secure_app.dart), a small payment app that uses everything
together.

## Builds for testers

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

## Before you publish

- [ ] The build is made without `SECURITY_MODE=testing`. For an APK,
      [`tool/check_release.dart`](../tool/check_release.dart) builds it and fails if the mode, the
      certificate, the package name or the debugger setting is wrong, or a native library is missing. Copy it to your app and use it in your CI.
      It does not check an app bundle or an iOS app.
- [ ] `SecurityInitialization.problems` is empty in a build with your release values.
- [ ] `appIntegrity` is `notDetected` in the app that you install **from the store**. A wrong
      hash would lock out every user.
- [ ] Your release build has run on real, honest devices of several makers, and none of the
      checks that you lock on was `detected`. See [limits](limits.md).
- [ ] The locked screen tells the user how to reach you.
- [ ] The app is built with `--obfuscate --split-debug-info=<folder>`.
- [ ] Your server refuses sensitive requests itself. See
      [server verification](server_verification.md).

For the first version, only [report](server.md) the results and lock nothing. When you know
what honest devices look like, start to lock.

### Turn it on step by step

1. Report only, for all users. Look at every `detected`, by model and system version.
2. Lock on one threat, for a small part of your users, such as with a staged rollout of the store.
3. Watch the reports and your support before you add another threat or more users.
4. Keep a way back. `lockOn` can come from a setting that your server gives, so that you can stop a
   false alarm without a new version. The package does not load such settings itself. If they do not
   arrive, use the values in the app.

Do the same again after a new major version of Android or iOS, and after you add an SDK.
