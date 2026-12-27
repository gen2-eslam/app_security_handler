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

The package is not on pub.dev yet. Add it from GitHub, at a fixed version:

```yaml
dependencies:
  app_security_handler:
    git:
      url: https://github.com/gen2-eslam/app_security_handler.git
      ref: 1.8.0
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

Call `configure` once, before `runApp`. A repackaged app has another name or another
signature, and the package can only see that if it knows yours:

```dart
import 'package:app_security_handler/app_security_handler.dart';
import 'package:flutter/material.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  AppSecurityHandler.instance.configure(
    SecurityConfig(
      mode: SecurityMode.fromBuild,
      androidPackageName: 'com.example.app',
      androidCertificateHashes: ['<base64 SHA-256 of the signing certificate>'],
      iosBundleIds: ['com.example.app'],
      iosTeamId: 'A1B2C3D4E5',
    ),
  );
  runApp(const MyApp());
}
```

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

- [ ] The build is made without `SECURITY_MODE=testing`.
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
