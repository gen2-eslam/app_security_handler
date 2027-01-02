# Checks

Everything the package can find, how to choose what runs, and how to read the results.

- [Read a result](#read-a-result)
- [Three ways to ask](#three-ways-to-ask)
- [Choose what runs](#choose-what-runs)
- [Overview](#overview)
- [Each check](#each-check)
- [Checks with their own methods](#checks-with-their-own-methods)
- [Lock the app](#lock-the-app)

## Read a result

Every check answers with a `ThreatStatus`:

| Field | Type | Meaning |
|---|---|---|
| `state` | `ThreatState` | `detected`, `notDetected` or `unknown` |
| `details` | `List<String>` | What was found, or why the state is unknown |
| `source` | `ThreatSource` | Who decided: `local`, `server` or `fallback` |
| `fallbackReason` | `FallbackReason?` | Why the device answered: `unreachable`, `noVerdict` or `notJudged` |
| `checkedAt` | `DateTime?` | When the check ended, or when your server gave its verdict |

- **`unknown` is not safe.** The check could not run, or the platform does not have it.
- **`notDetected` is not proof.** A tool that hides itself can cause it too.
- **Do not build logic on `details`.** The text can change between versions. Log it, to tell real
  threats from false alarms.

These `details` can come with `unknown` for any check:

| `details` | Meaning |
|---|---|
| `notSupported` | This platform, version or device does not have the check |
| `notConfigured` | `configure` did not get the values that it needs |
| `error:<name>` | The check, or a part of it, failed with this exception on Android |
| `timeout` | No answer for 30 seconds |
| `onlyEvents` | `checkThreat` cannot run it. Use `onThreat` or `onSecurityEvent` |

Some checks are `unknown` without any `details`.

A check often looks in several places. If one of them cannot be read, a finding of the others still
counts. Without a finding, the check is `unknown` and not `notDetected`, because it did not see
everything.

## Three ways to ask

To start everything at once and get a callback for each threat, see
[Start with callbacks](callbacks.md). These work with it or without it.

```dart
final security = AppSecurityHandler.instance;
```

**Once**, for example before a payment:

```dart
final root = await security.checkThreat(SecurityThreat.root);
if (root.state == ThreatState.detected) {
  log('${root.details}'); // For example [app:com.topjohnwu.magisk]
}

// Every check in `threats`. Completes when all of them have finished.
final Map<SecurityThreat, ThreatStatus> all = await security.checkAllThreats();
```

**Follow one check:**

```dart
final subscription = security.onThreat(SecurityThreat.hooks).listen((status) {
  // The first listener gets the current status, then every change.
});
```

**Follow everything in one stream:**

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
    log('${status.details}');
  case VpnEvent(:final status):
    log('${status.interfaces}');
  default:
}
```

`passcodeNotSet` is `detected` when the device has no passcode. The malware scan is
not in the stream, because it needs your rules. With `screenshot` in `threats`, Android 14
and later tell the user about each screenshot that the app detected it.

### When the checks run again

- Each time the app returns from the background, as long as someone listens. You do not need
  your own `AppLifecycleListener`.
- While the app is open, every `recheckInterval`, for the checks marked *repeats* in the
  [overview](#overview).
- At once after another `configure`.

Only changes are reported. Before a sensitive action, call `checkThreat`, because the last result
can be old.

## One decision from many results

`RiskPolicy` turns the results into one outcome, so that your rules are in one place. Make one for
each kind of action:

```dart
const transfer = RiskPolicy(
  detected: {
    SecurityThreat.root: RiskOutcome.verify,
    SecurityThreat.hooks: RiskOutcome.deny,
  },
  unknown: {SecurityThreat.hooks: RiskOutcome.retry},
);
final result = transfer.evaluate(await security.checkAllThreats());
if (result.outcome == RiskOutcome.deny) return refuse();
```

- **It only calculates.** It locks nothing: your app acts on the outcome.
- **Weak evidence cannot refuse anyone** by default. A sign that honest devices are known to have,
  such as a VPN or Google Play Games on PC, leads to `verify` at most. Change that with `weakLimit`.
- **An answer that is missing changes nothing** unless you say so in `unknown` or `fallback`. It is
  always in `unavailable`.
- **One cause counts once.** If your server refuses the device, `root`, `bootloader` and `emulator`
  are one piece of evidence.
- **There is no score.** A number would look exact, but nobody has measured how often each check is
  right on the phones of your users.

### Require an answer

Without more, a policy only looks at the results that you give it. To ask for evidence:

| Option | Meaning |
|---|---|
| `required` | These need a clear answer. No result, `unknown`, not supported or a fallback is `missing` |
| `requiredFromServer` | The same, and only your server counts |
| `missing` | The outcome then, `verify` by default and never milder than `monitor` |
| `maxAgeOf` | How old the answer of a check can be. Older ones are in `stale`, lead at least to `retry` and do not count for `required` |

Not every check exists on both platforms, so give each platform its own `required`.

### Policies to start from

They are starting points and have not been measured. Change them with what you see in your reports.

```dart
// An app for everyone: record, and warn about what the user can change.
const standard = RiskPolicy(
  detected: {
    SecurityThreat.hooks: RiskOutcome.warn,
    SecurityThreat.passcodeNotSet: RiskOutcome.warn,
  },
);

// A shop: a second step for the order, and nobody is refused by the device.
const order = RiskPolicy(
  detected: {
    SecurityThreat.root: RiskOutcome.verify,
    SecurityThreat.hooks: RiskOutcome.verify,
    SecurityThreat.appIntegrity: RiskOutcome.deny,
  },
  unknown: {SecurityThreat.hooks: RiskOutcome.retry},
);

// A company app on managed devices. The company decides what is allowed.
const company = RiskPolicy(
  detected: {
    SecurityThreat.root: RiskOutcome.deny,
    SecurityThreat.hooks: RiskOutcome.deny,
    SecurityThreat.appIntegrity: RiskOutcome.deny,
    SecurityThreat.passcodeNotSet: RiskOutcome.deny,
    SecurityThreat.outdatedSystem: RiskOutcome.deny,
  },
  required: {SecurityThreat.root, SecurityThreat.hooks},
);

// A new password, e-mail or phone number: who is it?
const accountChange = RiskPolicy(
  detected: {
    SecurityThreat.hooks: RiskOutcome.deny,
    SecurityThreat.root: RiskOutcome.verify,
    SecurityThreat.biometricsChanged: RiskOutcome.verify,
    SecurityThreat.deviceBinding: RiskOutcome.verify,
    SecurityThreat.ongoingCall: RiskOutcome.warn,
  },
  required: {SecurityThreat.hooks},
);

// A payment on Android: only a fresh verdict of your server counts.
const payment = RiskPolicy(
  detected: {
    SecurityThreat.root: RiskOutcome.deny,
    SecurityThreat.hooks: RiskOutcome.deny,
    SecurityThreat.appIntegrity: RiskOutcome.deny,
    SecurityThreat.ongoingCall: RiskOutcome.warn,
  },
  requiredFromServer: {SecurityThreat.root, SecurityThreat.appIntegrity},
  required: {SecurityThreat.hooks},
  maxAgeOf: {SecurityThreat.root: Duration(minutes: 2)},
);
```

A policy runs in the app, where it can be changed. For a payment, the server has to decide with
[a proof of this request](server_verification.md#one-action).

`signs` in the evidence, such as `root.file`, stay the same between versions, unlike `details`. They
have no paths, names of apps or addresses.

## Choose what runs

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

`recheckInterval` repeats only root, hooks, changed memory, debugger, ADB, Wi-Fi, location, automation,
traffic interception, keyboard and accessibility services, only while someone listens and
the app is open. The hook check reads the app's code in memory, so do not repeat it every second
or two.

`biometricsChanged` stays `detected` until you call `trustCurrentDevice()`. Ask the user
to sign in again first.

## Overview

*Default* means that it is in `SecurityThreat.standard`. *Server* means that
[server verification](server_verification.md) can decide it.

| `SecurityThreat` | Android | iOS | Default | Repeats | Server |
|---|---|---|---|---|---|
| [`root`](#root) | Yes | Yes | Yes | Yes | Yes |
| [`hooks`](#hooks) | Yes | Yes | Yes | Yes | |
| [`memoryTampering`](#memorytampering) | Yes | Yes | | Yes | |
| [`debugger`](#debugger) | Yes | Yes | Yes | Yes | |
| [`emulator`](#emulator) | Yes | Yes | Yes | | Yes |
| [`appIntegrity`](#appintegrity) | Yes | Yes | Yes | | Yes |
| [`unofficialStore`](#unofficialstore) | Yes | Yes | Yes | | Yes |
| [`secureHardwareMissing`](#securehardwaremissing) | Yes | Yes | Yes | | |
| [`deviceBinding`](#devicebinding) | Yes | Yes | | | |
| [`deviceIdChanged`](#deviceidchanged) | `unknown` | Yes | | | |
| [`timeSpoofing`](#timespoofing) | 13+, or `trustedTime` | `trustedTime` | Yes | | |
| [`adb`](#adb) | Yes | `unknown` | Yes | Yes | |
| [`obfuscationIssues`](#obfuscationissues) | Dart and R8 | Dart | | | |
| [`multiInstance`](#multiinstance) | Yes | `unknown` | Yes | | |
| [`unsecureWifi`](#unsecurewifi) | 12+ | `unknown` | Yes | Yes | |
| [`locationSpoofing`](#locationspoofing) | Yes | Yes | Yes | Yes | |
| [`automation`](#automation) | Yes | `unknown` | Yes | Yes | |
| [`bootloader`](#bootloader) | Yes | `unknown` | Yes | | Yes |
| [`untrustedAccessibility`](#untrustedaccessibility) | Yes | `unknown` | | Yes | |
| [`biometricsChanged`](#biometricschanged) | Yes | Yes | | | |
| [`outdatedSystem`](#outdatedsystem) | Yes | Yes | | | |
| [`insecureSettings`](#insecuresettings) | Yes | Yes | | | |
| [`trafficInterception`](#trafficinterception) | Proxy and added certificates | Proxy | | Yes | |
| [`untrustedKeyboard`](#untrustedkeyboard) | Yes | `unknown` | | Yes | |
| [`vpn`](#vpn) | Yes | Yes | Yes | | |
| [`passcodeNotSet`](#passcodenotset) | Yes | Yes | Yes | | |
| [`devMode`](#devmode) | Yes | `unknown` | Yes | | |
| [`screenshot`](#screenshot-screenrecording-and-ongoingcall) | 14+ | Yes | Yes | | |
| [`screenRecording`](#screenshot-screenrecording-and-ongoingcall) | 15+ | Yes | Yes | | |
| [`ongoingCall`](#screenshot-screenrecording-and-ongoingcall) | Yes | `unknown` | Yes | | |

### What to do with each

A suggestion that works for most apps:

| Do this | For | Why |
|---|---|---|
| Lock the app | `root`, `hooks`, `appIntegrity` | Honest users almost never have them |
| Refuse a payment | The above and `debugger` | |
| Warn the user | `trafficInterception`, `untrustedAccessibility`, `untrustedKeyboard`, `unsecureWifi`, `passcodeNotSet`, `ongoingCall` | Honest users have them too |
| Ask to sign in again | `deviceBinding`, `deviceIdChanged`, `biometricsChanged` | A new phone or finger causes them. Then call `trustCurrentDevice()` |
| Only log | `vpn`, `devMode`, `adb`, `emulator`, `unofficialStore`, `bootloader`, `screenshot` and the rest | They say little on their own |
| Fix your build | `insecureSettings`, `obfuscationIssues` | They are about your app and not about the user |

## Each check

### `root`

The device is rooted or jailbroken.

| `details` | Platform | Meaning |
|---|---|---|
| `file:<path>` | Both | A file that only a root tool or jailbreak installs |
| `app:<package>` | Android | A root app, such as Magisk, KernelSU or APatch |
| `mount` | Android | A root tool has mounted something over the system |
| `mount:cacerts` | Android | Something is mounted over the certificates of Android |
| `mount:writable` | Android | The file system of a system folder, such as `/` or `/vendor`, can be written to |
| `mount:module` | Android | A file of a Magisk or KernelSU module is mounted over the system |
| `build:test-keys` | Android | The system is signed with public test keys |
| `property:<name>` | Android | A system property that a normal device does not have |
| `selinux:off` | Android | SELinux does not enforce its rules |
| `hidden:<path>` | iOS | A jailbreak file that the normal functions do not show |
| `library:/var/jb`, `library:.jbroot` | iOS | A library of a jailbreak is loaded |
| `sandbox` | iOS | The app can write outside its sandbox |
| `volume:writable` | iOS | The system volume is writable |
| `mount:/usr/lib` | iOS | Something is mounted over the libraries of iOS |

`unknown` with `simulator` in the iOS Simulator, and with `mac` for an iOS app on a Mac. On Android,
`unknown` with `noMounts` if the app cannot read what is mounted, which every app normally can. iOS
also gives `noMounts` in that case. `noNativeCode` is explained [here](#nonativecode).

`build:test-keys` and `property:ro.debuggable` also come with an honest custom system, such as many
builds of LineageOS. If your app accepts those, set `acceptCustomAndroidSystem: true`. `root` then
ignores these two signs, and only these.

### `hooks`

A hooking framework such as Frida or LSPosed is inside the app, or code was changed in memory.

| `details` | Platform | Meaning |
|---|---|---|
| `library:<name>` | Both | A known hooking library is loaded, or on iOS any library from a folder of a jailbreak |
| `library:memory` | Android | A library was loaded from memory, and not from a file |
| `thread:<name>` | Both | A thread that Frida starts |
| `port:<number>` | Both | Frida's server answers on this device |
| `code:<library>` | Both | Code in memory differs from its file |
| `method:<class>.<name>` | Both | A watched function now leads to other code. `method:app_security_handler` on Android is one of this package |
| `table:<name>` | Both | A function table now leads to other code |
| `answer:<class>.<name>` | Android | A Java method gives another answer than the system itself. Only `File.exists` and `SystemProperties.get` |
| `pipe` | Android | An open file that Frida uses |
| `class:<name>` | Android | A class of Xposed or Substrate |
| `hidden:<library>` | iOS | A loaded library that the list of libraries does not show |
| `code:generated` | iOS | Code that was made in memory. Only reported together with another finding |

| `details` with `unknown` | Platform | Meaning |
|---|---|---|
| `noMemoryMap` | Android | The app cannot read its own memory map |
| `noCodeCheck` | Both | No code could be compared with its file |
| `uncheckedCode:<library>` | Android | Important code, such as `libc.so` or the package's own, could not be compared |
| `noThreads` | Both | The system did not give the list of threads |
| `noOpenFiles` | Android | The app cannot list its own open files |
| `noLibraryList` | iOS | The system did not give the list of libraries |

Some SDKs change system code themselves. Test your release build on real devices before you
lock because of it.

### `memoryTampering`

The app's own code, or a table that leads to it, was changed in memory, or lost its protection.
It is not in `standard`. [Memory integrity](memory_integrity.md) explains it, and how it differs from
`hooks`.

| `details` | Platform | Meaning |
|---|---|---|
| `code:<library>` | Both | Code in memory differs from its file, or on iOS was written to |
| `writableCode:<library>` | Both | The code of a library can be written to |
| `table:<name>` | Both | A function table leads to other code |
| `method:<class>.<name>` | Both | A watched method leads to other code |
| `import:<name>` | Both | A system function that this package needs leads somewhere else |
| `hidden:<library>` | Both | A library runs that the system's list does not have |
| `library:memory` | Android | A library without a file. Weak: alone it is no detection |
| `writableTable:<library>` | Both | A read-only table can be written to. Weak |
| `code:generated` | iOS | Code made in memory. Weak |
| `unchecked:<reason>` | Both | Something was found, and another part could not be checked |

`unknown` has `noMemoryMap`, `noCodeCheck`, `uncheckedCode:<library>` or `noLibraryList`, as `hooks` does.

### `debugger`

| `details` | Platform | Meaning |
|---|---|---|
| `native` | Both | A native debugger is attached, on Android to any thread |
| `java` | Android | A Java debugger is attached |
| `debuggable` | Android | The app allows a debugger, as every debug build does |
| `changedCodeAllowed` | iOS | iOS accepts changed code in the app. A debugger or a jailbreak causes that |

`unknown` with `noStatus` if the system does not tell the app about its own process, and with
`noThreads` if Android does not list its threads.

#### `noNativeCode`

On Android, `root`, `debugger`, `emulator` and `appIntegrity` read the system with the package's own C++
library. If Android cannot load it, they read through Java, which hooking tools can easily change. What
they find still counts, but finding nothing is then `unknown` with `noNativeCode`. `hooks` says
`noCodeCheck`. It should not happen in an app that is installed completely.

### `emulator`

An Android emulator, the iOS Simulator or a virtual iPhone, such as those of Corellium.

| `details` | Platform | Meaning |
|---|---|---|
| `hardware:…`, `product:…`, `model:…`, `device:…`, `property:…`, `fingerprint`, `manufacturer` | Android | A name that emulators give their hardware |
| `file:<path>` | Both | A file that only an emulator or a virtual iPhone has |
| `app:<package>` | Android | A system app of an emulator, such as BlueStacks |
| `renderer:<name>` | Android | A graphics driver that draws on a computer |
| `sensor:goldfish` | Android | The sensors of Android's own emulator |
| `playGames:<name>` | Android | Google Play Games on PC, which honest users play on, see [limits](limits.md) |
| `simulator` | iOS | The iOS Simulator |
| `board:<name>` | iOS | The main board of a virtual iPhone |
| `virtualMachine` | iOS | The kernel says that it runs in a virtual machine |
| `noGpu` | iOS | There is no GPU, which every iPhone has |

On iOS, only `simulator` is `detected`. The signs of a virtual iPhone make it `unknown`, so they
never lock the app: send them to your server as a sign of risk.

### `appIntegrity`

The app does not have the name or signature that you gave to `configure`, so someone changed and
signed it again. Set `androidPackageName`, `androidCertificateHashes`, `iosBundleIds` and
`iosTeamId`; [Getting started](getting_started.md#where-to-find-the-values) shows where to find
them. Without them it is `unknown` with `notConfigured`, and debug builds say so in the console.

| `details` | Platform | Meaning |
|---|---|---|
| `package:<name>` | Android | Another application ID |
| `certificate:<hash>` | Android | A certificate that is not in your list, as Android tells it |
| `apk:<hash>` | Android | The same, read from the APK file |
| `bundle:<id>` | iOS | Another bundle ID |
| `team:<id>` | iOS | Another team |
| `signature:<id>` | iOS | Another team in the signature of the app |
| `bundle:none`, `signature:none` | iOS | The app has no bundle ID or no signature |

On Android it is `unknown` with `noApkCertificate` if the app cannot read the certificate from the APK
file, because the answer of Android alone can be changed, and with `noCertificate` if Android does not
give one. The file is read for signatures of version 2 and later.

If you see `certificate:` in your own app from Google Play, you probably used the hash of your
upload key.

If you sign with a quantum-safe key too (version 3.2 of the APK signature), Android 17 reports the
quantum-safe certificate, and older versions the other one. List the hashes of both.

### `unofficialStore`

The app did not come from Google Play or a store in `androidStores`, or from the App Store or
TestFlight.

| `details` | Platform | Meaning |
|---|---|---|
| `installer:<package>` | Android | What installed the app, or `none`, for example with ADB. `com.android.shell` if a computer installed it with ADB and named another installer |
| `provisioningProfile` | iOS | A build from Xcode, an ad hoc or an enterprise build |
| `trollStore` | iOS | Installed with TrollStore |

`unknown` with `simulator` in the iOS Simulator.

```dart
SecurityConfig(androidStores: ['com.sec.android.app.samsungapps']) // Samsung Galaxy Store
```

### `secureHardwareMissing`

The device keeps keys in software (`software` on Android) or has no Secure Enclave
(`noSecureEnclave` on iOS).

### `deviceBinding`

The data of the app came from another device, for example from a backup (`deviceChanged`). The
first check remembers the device. It stays `detected` until you call `trustCurrentDevice()`.

### `deviceIdChanged`

iOS only. The app was removed and installed again (`reinstalled`). It stays `detected` until you call
`trustCurrentDevice()`.

### `timeSpoofing`

The clock is more than five minutes wrong. `details` has the difference, such as
`offsetSeconds:600`. Android 13 and later can compare with the time of the network. For iOS and
older versions, give the time of your server:

```dart
SecurityConfig(trustedTime: () => api.serverTime())
```

`unknown` with `noNetworkTime` or `trustedTimeFailed` when there is nothing to compare with.

### `adb`

Android only. Debugging is on over `usb` or `wifi`. Android 17 can hide this from apps, so there
it is `unknown` instead of `notDetected`.

### `obfuscationIssues`

The app was built without obfuscation: `dart` for the Dart code and `android` for the Java and
Kotlin code. Debug builds are always reported. Use it in a test of your release build.

### `multiInstance`

Android only. The app runs inside a cloning app such as Parallel Space: `folder:<path>`,
`clonedUser` or `uid:<package>`. Work profiles and other users are not reported.

### `unsecureWifi`

Android 12 and later. The Wi-Fi is `open` or uses `wep`. `unknown` while a VPN is running, and with
`noNetworkDetails` if Android does not describe the network.

### `locationSpoofing`

An app or a computer supplied the last known location: `provider:<name>` on Android and
`simulated` on iOS. `unknown` with `noPermission` or `noLocation`. The package never asks for the
permission. It stays `detected` after the fake GPS app stops, until the device gets a real
location.

### `automation`

Android only. Appium is installed (`app:<package>`, which does not mean that it is in use), or a
test drives the app (`monkey`, `testHarness`).

### `bootloader`

Android only. It asks the secure hardware of the device for a signed statement about the system,
and checks the signature up to Google.

| `details` | State | Meaning |
|---|---|---|
| `unlocked` | `detected` | The bootloader is open |
| `selfSignedSystem` | `detected` | Another system, such as GrapheneOS |
| `unverifiedSystem`, `verificationFailed` | `detected` | The system was not verified, or was changed |
| `revokedKey` | `detected` | The key is on Google's list of revoked keys |
| `softwareAttestation` | `unknown` | The statement did not come from secure hardware |
| `untrustedRoot`, `wrongChallenge` | `unknown` | The statement cannot be trusted |
| `wrongApp` | `unknown` | The statement was made for another app |
| `expiredCertificate` | `unknown` | A certificate of the key is out of date. The clock of the device can be wrong |
| `noRevocationList` | `unknown` | The list could not be downloaded. Your app needs `INTERNET` |

If your app accepts another system, such as GrapheneOS, give `trustedAndroidBootKeys` the hashes of
its boot keys, as 64 hex characters. The makers publish them, for example
[GrapheneOS](https://grapheneos.org/articles/attestation-compatibility-guide). A system with such a
key is `notDetected` if the bootloader is locked and the rest of the statement is right. This does
not change `root`, and not what your server or Play Integrity says.

It downloads Google's public list at most once a day. Nothing about the user or the device is in
the request.

### `untrustedAccessibility`

Android only. An accessibility service is on that is not from the system, Google Play, a store in
`androidStores` or `trustedAccessibilityApps` (`app:<package>`). Malware uses such services to read
the screen and tap for the user. Some people need such an app, so do not lock because of it.

Another app can use the name of one that you trust. Add the base64 SHA-256 hash of its certificate to
accept only the real one: `trustedAccessibilityApps: ['com.example.reader:<hash>']`. The same works in
`trustedKeyboards`.

### `biometricsChanged`

A fingerprint or face was added (`changed`) or all were removed (`removed`) since the first check.
It stays `detected` until you call `trustCurrentDevice()`. `unknown` with `noBiometrics` when none
is enrolled, and with `error:<name>` when the key store of Android fails.

### `outdatedSystem`

The system is older than your minimum: `sdk:<level>`, `securityPatch:<date>` or `ios:<version>`.
Set `minimumAndroidSdk`, `minimumAndroidSecurityPatch` or `minimumIosVersion`; without them it is
`unknown` with `notConfigured`. `noSecurityPatch` means that the device does not say how old its
security update is. Many honest devices no longer get updates, so set the minimum low.

### `insecureSettings`

`insecureSettings` looks at the settings of your finished app, with what other packages
added to them. It is about your build and not about the user, so use it while you
develop or in a test, and do not lock the app because of it:

```dart
final settings = await security.checkThreat(SecurityThreat.insecureSettings);
assert(settings.state != ThreatState.detected, '${settings.details}');
```

| `details` | Platform | Meaning | Fix |
|---|---|---|---|
| `backup` | Android | The app's data can be in a backup | `android:allowBackup="false"`. Since Android 12 some phones still copy the data to a new phone: `dataExtractionRules` stops that |
| `http` | Both | Plain http is allowed everywhere | Remove `usesCleartextTraffic` or `cleartextTrafficPermitted`, or `NSAllowsArbitraryLoads` on iOS |
| `http:web`, `http:media`, `http:<domain>` | iOS | Plain http is allowed in web views, for media or for a domain | Remove the exception |
| `tls:<domain>` | iOS | TLS 1.0 or 1.1, which are broken, are allowed for a domain | Remove `NSExceptionMinimumTLSVersion` |
| `exported:<class>` | Android | Every other app can open this part of yours. A permission of the level `normal` does not help, because Android gives it to every app | `android:exported="false"`, or a permission of the level `signature` |
| `exportedPath:<class>` | Android | A provider is protected, but some of its paths have a permission that every app can get | A permission of the level `signature` for these paths |
| `undefinedPermission:<name>` | Android | A part of the app needs a permission with the app's own name that nobody defines. Another app can define it | Define it with the level `signature` |
| `normalPermission:<name>` | Android | The app defines a permission that every app gets | `android:protectionLevel="signature"` |
| `forwardSecrecy:<domain>` | iOS | Old traffic can be read by someone who gets the server's key later | Remove `NSExceptionRequiresForwardSecrecy` |
| `fileSharing` | iOS | A computer can read the app's Documents folder | Remove `UIFileSharingEnabled` |
| `fileSharing:otherApps` | iOS | The user can also open that folder in other apps | Remove `LSSupportsOpeningDocumentsInPlace` or `UISupportsDocumentBrowser` |

The [application security audit](application_security_audit.md) finds more, and while you build. It reads the
settings on your computer and also names the line to fix.

If you need a setting, copy its text to `acceptedSettings` in `SecurityConfig`, for example
`acceptedSettings: ['backup']` if you exclude your secrets from the backup with
`dataExtractionRules`.

### `trafficInterception`

Someone may be able to read the traffic.

| `details` | Platform | Meaning |
|---|---|---|
| `proxy:<host>:<port>` | Both | The device uses a proxy |
| `proxy:automatic` | Both | A file or the network chooses the proxy |
| `certificate:<name>` | Android | An authority was added to the device |

Companies and schools do that too. This check only tells you; [certificate
pinning](certificate_pinning.md) stops it.

### `untrustedKeyboard`

Android only. The keyboard is not from the system, Google Play, a store in `androidStores` or
`trustedKeyboards` (`app:<package>`). `unknown` with `noKeyboard`. On iOS, use
[`setThirdPartyKeyboardBlocking`](screen_protection.md#keyboards).

### `vpn`

A VPN is running. `details` has its network interfaces. Same as [`checkVpn`](#running-vpn).

### `passcodeNotSet`

The device has no screen lock. Same as [`checkPasscode`](#passcode).

### `devMode`

Android only. The developer options are on. Same as [`checkDevMode`](#developer-mode).

### `screenshot`, `screenRecording` and `ongoingCall`

These are only known when they happen, so only `onThreat` and `onSecurityEvent` report them.
`checkThreat` answers `unknown` with `onlyEvents`, and `checkAllThreats` leaves them out. A
`screenshot` is reported each time and never becomes `notDetected`. See
[screenshots](screen_protection.md#screenshots),
[screen recording](screen_protection.md#screen-recording) and
[calls](screen_protection.md#calls-and-screen-control-android).

## Checks with their own methods

Six checks also have methods with a type of their own. They run when you call or listen to them,
also if they are not in `threats`.

| Check once | Follow | Type |
|---|---|---|
| `checkVpn()` | `onVpnChanged` | `VpnStatus` |
| `checkPasscode()` | `onPasscode` | `PasscodeStatus` |
| `checkDevMode()` | `onDevMode` | `DevModeStatus` |
| – | `onScreenshot` | `ScreenshotEvent` |
| – | `onScreenRecording` | `ScreenRecordingStatus` |
| – | `onOngoingCall` | `CallState` |

### Running VPN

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

## Lock the app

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
