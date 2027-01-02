# Example

Three apps that show how to use `app_security_handler`.

| File | What it is |
|---|---|
| [lib/main.dart](lib/main.dart) | The smallest setup: `initialize` with callbacks, and a page with the status. Start here |
| [lib/secure_app.dart](lib/secure_app.dart) | A small payment app that uses the package from start to end. Copy from this one |
| [lib/all_checks.dart](lib/all_checks.dart) | A page with every check and every protection. Use it to test a device |

You need Flutter 3.47.6 or later, and Android 11 or iOS 18.

```bash
cd example && flutter run
```

## Every check on one page

```bash
cd example && flutter run -t lib/all_checks.dart
```

To test a device, use a release build, because a debug build is always reported by `debugger` and
`obfuscationIssues`:

```bash
cd example && flutter run --release -t lib/all_checks.dart --obfuscate --split-debug-info=build/symbols
```

This page runs all checks, also those that are off by default, and repeats them every 10 seconds.
Some results are normal here:

| Result | Why |
|---|---|
| `appIntegrity: unknown`, `notConfigured` on Android | It needs the hash of your key, see below |
| `unofficialStore: detected` | The app did not come from a store |
| `insecureSettings: detected`, `backup` | The example did not turn off Android's backup |
| `locationSpoofing: unknown`, `noPermission` | The example does not ask for the location |
| `emulator` and `secureHardwareMissing: detected` | On an emulator |

The example is signed with the debug key of your computer. To try `appIntegrity` on Android, get
its hash:

```bash
keytool -exportcert -alias androiddebugkey -keystore ~/.android/debug.keystore -storepass android | openssl dgst -sha256 -binary | base64
```

and pass it to the build:

```bash
cd example && flutter run -t lib/all_checks.dart --dart-define=ANDROID_CERT_HASHES=<hash>
```

On an iPhone, choose your own team in Xcode and pass it with `--dart-define=IOS_TEAM_ID=<team>`. If
you change the bundle ID, change it in `lib/all_checks.dart` too.

## The payment app

```bash
cd example && flutter run -t lib/secure_app.dart
```

In a debug build it runs in testing mode: a yellow bar shows what was detected, and nothing is
locked. To see what your users would get:

```bash
cd example && flutter run --release -t lib/secure_app.dart
```

`api.example.com` and the pins are placeholders, so a payment always ends with an error. Replace
everything that is marked with `TODO`.

## More

- [Documentation](../doc/README.md)
- [What each result means](../doc/checks.md#each-check)
