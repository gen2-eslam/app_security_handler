![App Security Handler: runtime security checks for Flutter apps](doc/images/banner.png)

# app_security_handler

[![License: MPL 2.0](https://img.shields.io/badge/license-MPL_2.0-blue)](LICENSE)
![Platforms: Android and iOS](https://img.shields.io/badge/platforms-Android_%7C_iOS-informational)
[![Contributions welcome](https://img.shields.io/badge/contributions-welcome-brightgreen)](CONTRIBUTING.md)

Runtime security for Flutter apps on Android and iOS. It finds rooted and jailbroken devices,
hooking tools, debuggers, changed apps and 26 other risks, protects sensitive screens, checks
links and requests from other apps, and pins your server's key. **Every feature is optional: nothing runs until you use it.**

[Documentation](doc/README.md) · [Example](example/README.md) ·
[Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

> [!WARNING]
> This package does not make an app secure on its own, and someone who controls the device can
> get around a check. Treat the results as a risk signal. How your app signs users in, stores
> data, checks input and encrypts is **your app's responsibility**. See
> [what your app has to do](doc/app_security_guide.md).

## Features

| | What you get | Read |
|---|---|---|
| **Callbacks** | One call to start, and a function for each threat | [Start with callbacks](doc/callbacks.md) |
| **Device** | Root, jailbreak, emulator, unlocked bootloader, missing screen lock, old system | [Checks](doc/checks.md) |
| **App** | Frida and other hooks, debugger, changed signature, unofficial store, cloned app, unsafe settings | [Checks](doc/checks.md) |
| **Surroundings** | VPN, proxy, added certificates, open Wi-Fi, fake location, wrong clock, calls, unknown keyboards and accessibility services | [Checks](doc/checks.md) |
| **Screen** | Block screenshots, recordings, overlays and other keyboards, and cover the app switcher | [Screen protection](doc/screen_protection.md) |
| **Connection** | Pin your server's key, or the authorities of your CDN | [Certificate pinning](doc/certificate_pinning.md) |
| **Server** | Send results to your server, let it decide with Play Integrity and App Attest, or prove one request | [Server](doc/server.md) |
| **Decision** | Hide the app until the first checks finish, verify again while it is open, and turn many results into one outcome | [Getting started](doc/getting_started.md#wait-for-the-first-checks), [Risk policy](doc/checks.md#one-decision-from-many-results) |
| **Memory** | Find changes to the app's own code while it runs | [Memory integrity](doc/memory_integrity.md) |
| **Other apps** | Scan for dangerous apps with your own rules, or hear about remote control and screen capture from your server. Android | [Malware scan](doc/malware_scan.md), [App access risk](doc/app_access_risk.md) |
| **Requests** | Rules for links, web pages and their messages, and for what other apps send to your native code | [Deep links](doc/deep_link_security.md), [Web views](doc/webview_security.md), [Android](doc/android_ipc_security.md), [iOS](doc/ios_platform_security.md) |
| **Before a release** | One command that looks for unsafe settings of your app | [Security audit](doc/application_security_audit.md) |

Not every check exists on both platforms. The [overview](doc/checks.md#overview) shows which.

## Requirements

- Android 11 (API level 30) or later: `minSdk = 30`
- iOS 18 or later
- Dart 3.13.5 or later, which is part of Flutter 3.47.6
- The Android NDK and CMake, to build for Android

## Install

The package is not on pub.dev yet. Add it from GitHub:

```yaml
dependencies:
  app_security_handler:
    git:
      url: https://github.com/gen2-eslam/app_security_handler.git
      ref: main # Or a commit, so that it cannot change under you
```

[Getting started](doc/getting_started.md) has the setup of each platform and where to find the
values below.

## Start here

This is enough for most apps:

```dart
import 'package:app_security_handler/app_security_handler.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await AppSecurityHandler.instance.initialize(
    // 1. Describe your app.
    config: SecurityConfig(
      mode: SecurityMode.fromBuild, // Open while you develop, see "Builds for testers"
      androidPackageName: 'com.example.app',
      androidCertificateHashes: ['<base64 SHA-256 of the signing certificate>'],
      iosBundleIds: ['com.example.app'],
      iosTeamId: 'A1B2C3D4E5',
    ),
    // 2. Say what to do when something is found. Every check has its callback.
    callbacks: SecurityCallbacks(
      onRootDetected: (event) => report('root'),
      onJailbreakDetected: (event) => report('jailbreak'),
      onHookDetected: (event) => report('hook'),
      onMemoryTamperingDetected: (event) => report('changed memory'),
      onUnknown: (event) => report('no answer: ${event.threat.name}'),
      onInitialChecksCompleted: (summary) => print(summary),
    ),
  );
  runApp(const MyApp());
}
```

`initialize` completes when the checks have started, not when they are done. All callbacks and
their order are in [Start with callbacks](doc/callbacks.md).

To close the app on a dangerous device, and to protect a sensitive page:

```dart
class MyApp extends StatelessWidget {
  const MyApp({super.key});

  @override
  Widget build(BuildContext context) => MaterialApp(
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
  );
}

// Around a page with passwords, cards or private data.
const SensitivePage(child: PaymentPage());
```

In debug builds the console tells you about a check that misses its values.

## Common tasks

```dart
final security = AppSecurityHandler.instance;

// Check again before a sensitive action.
final root = await security.checkThreat(SecurityThreat.root);
if (root.state == ThreatState.detected) return refusePayment();

// Follow every check in one stream.
security.onSecurityEvent.listen(
  (event) => log('${event.name}: ${event.state.name}'),
  onError: (Object error) => log('A check failed: $error'),
);

// Refuse a server that does not have your key.
final client = AppSecurityHandler.pinnedHttpClient(
  pins: {
    'api.example.com': {'<current pin>', '<backup pin>'},
  },
);

// Copy a password, and remove it from the clipboard after 30 seconds.
await security.copySensitive(password, clearAfter: const Duration(seconds: 30));
```

Links come from anyone, so check them before you use them. The package does not see them by itself:

```dart
final links = DeepLinkPolicy(
  schemes: {'https'},
  hosts: {'example.com'},
  paths: {'/account', '/orders/:id'},
);

if (security.validateDeepLinkText(link, policy: links).isAllowed) open(link);
```

Look for unsafe settings of your app before a release:

```bash
dart run app_security_handler:audit
```

`unknown` means that a check could not run, so do not treat it as safe.

**Give testers their own build.** A release build can lock them out, because they use emulators
and rooted phones. With `mode: SecurityMode.fromBuild`, build theirs with
`--dart-define=SECURITY_MODE=testing`, and never publish that build. See
[builds for testers](doc/getting_started.md#builds-for-testers).

## A complete example

[example/lib/secure_app.dart](example/lib/secure_app.dart) is a small payment app that uses
the package from start to end. [example/lib/main.dart](example/lib/main.dart) is the smallest
setup. The payment app shows an order that works for most apps:

| Step | What | Why |
|---|---|---|
| 1 | `initialize` before anything else | The checks need to know your app |
| 2 | `SecurityCallbacks` and `startReporting` | Your pages and your server see what was found |
| 3 | `SecurityGate` with `verification` for root, hooks and a changed app | Close the app only for what honest users almost never have |
| 4 | A warning for a proxy, an unknown keyboard or a call | Honest users have these too |
| 5 | `SensitivePage` around sensitive pages only | Its protections get in the way of normal use |
| 6 | `checkThreat` and `RiskPolicy` before a payment | An earlier result can be old |
| 7 | `pinnedHttpClient` for every request | Stops the interception that step 4 only reports |

Sign-in, the storage of the token and the checks on the server are marked with `TODO`: they
are [your app's part](doc/app_security_guide.md).

[example/README.md](example/README.md) shows how to run it.

## Limits

- Tools that hide root, a jailbreak or Frida can defeat these checks. For stronger proof, add
  [server verification](doc/server_verification.md).
- Honest users can be `detected` too. Test your release build on real devices, and start by
  only logging the results before you lock anyone out.
- Links, web views and requests from other apps are only checked if your app passes them to a policy.
- Some iOS checks have not been tested on a real device with a jailbreak.

Read [all limits](doc/limits.md) before you block users.

## Contributing

This project grows with help from people who know Android, iOS and reverse engineering better
than one person can. You can help without writing code:

- **Test it** on your devices, above all rooted or jailbroken ones, and report false alarms.
- **Break it.** If you get around a check, tell us how.
- **Teach us.** Share a book, paper, talk or tool about operating system internals, root,
  jailbreaks or hooking.

[CONTRIBUTING.md](CONTRIBUTING.md) shows how to start.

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
| [RootBeer](https://github.com/scottyab/rootbeer) | Apache 2.0 | Android: root files in the folders of `PATH`, and writable system folders |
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
