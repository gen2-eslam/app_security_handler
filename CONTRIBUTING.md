# Contributing

Thank you for helping. Every kind of help counts: a test on your phone, a link to a good paper,
or code.

## Test it on your device

Reports from real devices are what the project needs most.

1. Run `lib/all_checks.dart` of the example as in [example/README.md](example/README.md), as a
   release build.
2. Compare the results with what you know about the device. On an honest device, `root`, `hooks`,
   `debugger`, `emulator` and `appIntegrity` must never be `detected`.
3. Open an [issue](https://github.com/gen2-eslam/app_security_handler/issues) with:
   - the device and the version of its system,
   - whether it is rooted or jailbroken, and with which tool and version,
   - how you installed the app,
   - the name of the check, its state and its `details`, word for word.

`details` can name apps on your device, so remove what you do not want to share.

| Most wanted | Why |
|---|---|
| Honest phones by Samsung, Xiaomi, Oppo and others | Changes by the maker cause most false alarms |
| Honest iPhones from TestFlight or the App Store | `code:` in `hooks` has only been tested in the Simulator |
| Jailbroken iPhones with iOS 18 or later | These checks have not been tested on a real device |
| Android with a hidden Magisk, KernelSU or APatch | They may pass `root` |

[doc/device_testing.md](doc/device_testing.md) has the full plan. Only test on devices
that are yours.

## Get around a check

If a check misses something, or you found a way around it, open an issue with the tool, its
version and the steps. The checks run on a device that the attacker controls, so a way around one
is expected and can be discussed in the open. If you find a problem that puts the users of an app
at risk, such as a leak of their data, do not write the details in a public issue: ask there for
a private way to send them.

## Share what you know

Open an issue with a link and one sentence about what it teaches. We are looking for material on:

- Android and iOS internals: boot, processes, memory, permissions and sandboxes
- Root and jailbreaks, and how they hide
- Hooking with Frida, LSPosed, Zygisk and inline hooks
- Hardware attestation, Play Integrity and App Attest

## Change the code

```bash
git clone https://github.com/gen2-eslam/app_security_handler.git
cd app_security_handler
flutter pub get
```

[How it works](doc/how_it_works.md) explains the method of each check, and how to add a check or a
screen protection. For a large change, open an issue first.

Before you open a pull request, run what fits your change:

```bash
flutter analyze
```

```bash
flutter test
```

```bash
cd example && flutter build apk --debug && cd android && ./gradlew :app_security_handler:testDebugUnitTest
```

The same checks and some more run for each pull request, see `.github/workflows/ci.yml`.

The tests of the iOS part are in `example/ios/RunnerTests`. First let Flutter write its settings
for iOS, again after each `flutter pub get`:

```bash
cd example && flutter build ios --simulator --debug --config-only
```

Then open `example/ios/Runner.xcworkspace` in Xcode, choose a simulator and press ⌘U.

A good pull request:

- does one thing, and says why,
- has a test for a new check or a fixed mistake,
- answers `unknown`, and not `notDetected`, when a check could not run,
- adds new results to [doc/checks.md](doc/checks.md) and what it cannot see to
  [doc/limits.md](doc/limits.md),
- does not copy code from projects with another license. Name what inspired you in the README.

Your contribution is published under the [Mozilla Public License 2.0](LICENSE).
