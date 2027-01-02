## Unreleased

Nothing is removed, and no new check is on by default. `insecureSettings`, if you use it, can find more.

New, all optional:

* `SecurityThreat.memoryTampering`, `onMemoryTamperingDetected` and `checkMemoryIntegrity` find changes to
  the app's own code in memory. They also look at memory that lost its protection, at libraries that hide
  from the linker, and at the functions that this package needs. See `doc/memory_integrity.md`.
* Your server can send Google's app access risk and Play Protect state to the app: `accessRisk`,
  `checkAccessRisk`, `onDeviceControlRisk` and three more callbacks. See `doc/app_access_risk.md`.
* `DeepLinkPolicy` and `WebViewPolicy` say which links, pages and messages your app accepts. You call
  them, and `onUnsafeDeepLink` and the other callbacks hear what was rejected. See
  `doc/deep_link_security.md` and `doc/webview_security.md`.
* Android: `IntentPolicy`, `CallerPolicy` and `InternalReceiver` check what other apps send to your own
  Kotlin code. iOS: `WebMessageSenders` does it for your own `WKWebView`. See
  `doc/android_ipc_security.md` and `doc/ios_platform_security.md`.
* `dart run app_security_handler:audit` looks for unsafe settings of your app on your computer. See
  `doc/application_security_audit.md`.
* `RiskPolicy` counts a change that both `hooks` and `memoryTampering` found only once.

Changed:

* `insecureSettings` can find more: `exportedPath:`, `undefinedPermission:` and `normalPermission:` on
  Android, and `forwardSecrecy:` and `fileSharing:otherApps` on iOS. Accept what you need in
  `acceptedSettings`.

If you have a `switch` over `SecurityThreat` without a default, add the new value.

## 1.11.0

One call to start, a callback for each threat, and stricter rules for answers that are missing.
Nothing is removed, and apps that use 1.10.0 compile without a change. Read *Changed* if you use
`serverVerification`.

New, all optional:

* `initialize` takes the configuration and `SecurityCallbacks`, and starts the checks. Every threat has
  a callback of its own, and there are general ones for what was found, resolved, unknown or not
  supported, and for errors. `startMonitoring`, `stopMonitoring`, `attachListener`, `detachListener`,
  `refresh` and `phase` control it. See `doc/callbacks.md`.
* `RiskPolicy.required`, `requiredFromServer`, `missing` and `maxAgeOf` ask for evidence. Without
  them, a check that never ran changed nothing.
* `GateVerification.continuous` keeps asking for the required answers while the app is open. You have to
  choose whether the app stays open or is covered when they are lost.
* `ServerVerification.decides` says which threats your server judges.
* `ThreatStatus.fallbackReason` and `checkedAt` tell why the device answered, and when.
* `SecurityConfig.malwareRules` scans once when the callbacks start, and `SecurityConfig.problems` tells
  about values that are probably a mistake.
* `tool/check_release.dart` also fails if a native library is missing for a processor, and compares the
  package name with `--package`.
* The example starts with a small app. The page with every check is now `lib/all_checks.dart`.

Changed:

* If your server answers but leaves out a field, the local result for it is now
  `ThreatSource.fallback`, and not `local`. A `SecurityGate` with that threat in `required` stays
  closed. If your server never judges it, leave it out of `decides`.
* On iOS, `devMode` is now `unknown` with `notSupported`, as the other checks that iOS does not have.

Fixed:

* A bad verdict of your server was forgotten when a later answer left out that field.
* After `configure`, a new listener could first get a result of the old configuration.
* A list that was given to `SecurityConfig` could be changed afterwards.

## 1.10.0

New features and fixes, and nothing to change in your code. Nothing new is on by default, and no
existing setting changes its default.

New, all optional:

* `SecurityGate.verification` shows your own screen until the first checks finish. Without it, the
  app is visible at once, as before. A threat in `required` that your server decides needs its
  answer, and not only one of the device.
* `RiskPolicy` turns the results into one outcome, such as `warn` or `deny`. It only calculates.
* `proveRequest` binds a proof from Google or Apple to one request, such as a payment.
* Android: `trustedAndroidBootKeys` accepts other systems, such as GrapheneOS, in `bootloader`, and
  `acceptCustomAndroidSystem` accepts test keys and a debuggable build in `root`.
* `SecurityReport.source` tells your server who decided. It is only in the JSON if that was not the
  device alone.
* Android: `trustedKeyboards`, `trustedAccessibilityApps` and `allowedPackages` can have the hash of an
  app's certificate, as `package:hash`. Another app with the same name is then not accepted.
* iOS: `insecureSettings` reports `tls:<domain>` if TLS 1.0 or 1.1 is allowed.
* `tool/check_release.dart` builds an APK and fails if it is in testing mode, debuggable or signed
  with the wrong key.

No good answer without a full check:

* If a part of `root`, `hooks`, `emulator` or `appIntegrity` on Android fails, a finding of the other
  parts still counts. Without one, the check is `unknown` and no longer `notDetected`.
* Android: `hooks` is `unknown` with `noCodeCheck` or `noMemoryMap`, and `debugger` with `noThreads`
  or `noStatus`, if they could not look.
* Android: `root`, `debugger`, `emulator` and `appIntegrity` are `unknown` with `noNativeCode` if Android
  cannot load the C++ library of the package and they found nothing. They read through Java then.
* Android: `hooks` is `unknown` with `uncheckedCode:<library>` if important code, such as `libc.so`, could
  not be compared. Before, one page of any library was enough.
* Android: `unsecureWifi` is `unknown` with `noNetworkDetails` if Android does not describe the network.
* iOS: `hooks` and `debugger` are `unknown` if the system does not give its lists or its status.
* `obfuscationIssues` is `unknown` if the check on the device failed.
* `checkVpn`, `checkPasscode` and `checkDevMode` are `unknown` with `timeout` after 30 seconds.

Fixed:

* iOS: `hooks` did not see changed code next to code that was not changed.
* Android: `mount:writable` no longer comes from a system folder on a read-only file system.
* Android: an app that ADB installed in the name of a store counted as one from that store, in
  `unofficialStore`, `untrustedKeyboard`, `untrustedAccessibility` and `scanForMalware`.
* Android: `insecureSettings` also reports an exported part whose permission every app gets.
* Android: `hooks` also watches the methods of this package, and its library no longer exports its
  functions by name.
* Android: apps on an SD card that is part of the storage count as apps.
* A late answer of your server could make the app forget a good App Attest key.
* `reuseFor` also counts the time that the phone sleeps.
* The repeats while the app is open no longer ask your server each time. They use its last verdict or
  check on the device, and ask again only when a good verdict is older than an hour.
* `copySensitive` clears an earlier secret also if copying the new one fails.
* A `send` of `SecurityReporter` that never ends no longer stops all later reports: see `sendTimeout`.
* `pinnedHttpClient` refuses a host with `*`, which never matched anything.
* A pin in the URL form of base64 was accepted, but never matched, so every request failed.
* A certificate that cannot be read closes the connection with a `CertificatePinningException`.
* An answer of your server without any verdict is now `ThreatSource.fallback` and no longer `local`,
  so `RiskPolicy.fallback` applies to it. One that leaves out only some fields is as before.
* A bad verdict of your server stays until it gives another one. Before, blocking the network and
  opening the app again replaced it with the answer of the device.
* An answer of a native check that is not a map is `unknown`, and no longer stops `checkAllThreats`.
* iOS: the privacy manifest is now a part of the built app.
* Android: `root` knows two more root apps, SukiSU and ReSukiSU.
* Android: `hooks` is faster in release builds. It finds the same.
* `onFailure` gets Google's error code for Play Integrity.

Documentation:

* The example for Play Integrity no longer reports honest players on Google Play
  Games on PC as `root` and `bootloader`. If you copied it to your server, update it there.
* What to do with a key attestation from software, where two rules disagreed.
* A plan to turn the checks on step by step, and to change a pinned key without locking anyone out.
* What was tested on an emulator with signs of root, and an evaluation with the open points.

## 1.9.1

Fewer false alarms:

* Android: `hooks` ignores the name of your own app, which can contain a word such as `frida`.
* Android: `biometricsChanged` is no longer `detected` when the key store itself fails.

No good answer without a full check:

* A check that gives no answer for 30 seconds is `unknown` with `timeout`. Before, it stopped the
  repeats of that check until the app was opened again.
* Android: `appIntegrity` is `unknown` with `noApkCertificate` if the APK file cannot be read.
* Android: `bootloader` is `unknown` with `expiredCertificate` if a certificate is out of date, as
  Google asks. Old keys from the factory still count.
* Android: a missing native function makes a check `unknown`, and does not close the app.
* iOS: `root` is `unknown` with `noMounts` if the app cannot read what is mounted.

Also:

* Android 11 to 13: `setScreenControlBlocking` keeps back the events that tell accessibility
  services what the user types.
* `ServerVerdict.isAppAttestKeySaved`: your server can say that it has the App Attest key but cannot
  judge the app now, so that the app does not make another key.

## 1.9.0

* Android: `root` finds files of Magisk or KernelSU modules over the system (`mount:module`).
* Android: `hooks` finds a library that was loaded from memory, whatever its name is
  (`library:memory`), such as a renamed Frida.
* Android: `debugger` looks at every thread, and asks again after half a second, because Android
  itself attaches for a moment when it reports a problem.
* Android: `emulator` finds the sensors of Android's emulator (`sensor:goldfish`).
* iOS: `root` finds a folder mounted over the libraries of iOS (`mount:/usr/lib`), as some versions
  of Dopamine do.
* iOS: `hooks` also reports libraries from the folders of a jailbreak whose names it does not know.
* Documentation: what your server can check with Google's app access risk and with the validation
  category of App Attest.

## 1.8.0

Fewer false alarms:

* Android: `hooks` no longer reports `table:<library>` for a library that was made for pages of
  4 KB, on a device with pages of 16 KB.
* Android: `appIntegrity` reads version 3.2 of the APK signature, which Android 17 uses for apps
  that are also signed with a quantum-safe key.
* Android: `setObscuredTouchBlocking` no longer hides the app from accessibility services on
  Android 14 and later. Use `setScreenControlBlocking` for that.
* iOS: `hooks` no longer reports an app, or a library inside it, only because a part of its name
  is the name of a hooking tool, such as "substitute".
* `ServerVerdict.isBootGenuine` lets your server decide `bootloader` alone. If it is false, a
  false `isDeviceGenuine` no longer counts as `root` and `emulator`, for example on GrapheneOS.

Fewer gaps:

* Android: `root` is `unknown` with `noMounts`, and not `notDetected`, if the app cannot read what
  is mounted.
* Android: `onOngoingCall` also finds calls whose sound goes to another device.

## 1.7.0

* Android: `root` also looks for `su` in the folders of `PATH`, for the `magisk` file in every
  folder where it looks for `su`, and for system folders that are writable (`mount:writable`).
* Android: `root` reports `property:ro.adb.secure` if adb needs no permission from the user.
  Android 14 and later hide `ro.debuggable` and `ro.secure` from apps, but not this property.

## 1.6.0

* Android: `hooks` compares the answers of `File.exists` and `SystemProperties.get` with those
  of the system, and reports a difference as `answer:<class>.<name>`.
* Android: `emulator` also finds emulators by their graphics driver (`renderer:<name>`) and
  the apps that come with them (`app:<package>`). The manifest adds `<queries>` entries for
  launchers and for an app of Genymotion.
* Android: `bootloader` is `unknown` with `wrongApp` if the hardware's statement was made for
  another app.
* Android: `ServerVerification.androidKeyAttestation` also sends that statement to your server,
  in `IntegrityProof.keyAttestation`. It is off by default.
* iOS: `emulator` is `unknown`, with the sign in `details`, on what looks like a virtual iPhone,
  such as those of Corellium.
* iOS: `root` and `hooks` know more folders of palera1n and roothide.
* iOS: `debugger` asks the kernel directly, so a hook of `sysctl` does not hide a debugger.

## 1.5.0

* Android: `emulator` also finds Google Play Games on PC, and more names of old emulators.
* Add full documentation in `doc/`, a shorter README and a guide for contributors.

## 1.4.0

* `scanForMalware` can report apps by what they can do together, such as controlling the
  screen and drawing over other apps: `MalwareRules.signals`, with
  `MalwareRules.bankingTrojanSignals` as a start. `SuspiciousApp.signals` lists them.
* Fix `MalwareRules.grantedPermissions`: `SYSTEM_ALERT_WINDOW` and other permissions with a
  page of their own in the settings never counted as granted.
* `MalwareRules.blockedHashes` is compared with every APK file of an app, not only the first.
* The Android manifest adds `<queries>` entries for notification listeners and device
  admins, so that the scan sees them without an icon.

## 1.3.1

* Change the license from GPL 3.0 to MPL 2.0. Apps that include this package can be closed
  source. Only changes to the files of the package itself have to be published.

## 1.3.0

* Add a license: GPL 3.0. Apps and packages that include this one and are given to others must
  be open source under the same license.
* Credit the projects that inspired the checks in the README.
* Add `SecurityConfig.mode` for builds that go to testers. In `SecurityMode.testing` the
  checks still report, but nothing is locked or blocked. `SecurityMode.fromBuild` reads
  `--dart-define=SECURITY_MODE=testing`. Without `mode`, nothing changes.
* `SecurityConfig.threats` now chooses every check. VPN, passcode, developer mode,
  screenshots, screen recording and calls are in `SecurityThreat` too, so `checkThreat`,
  `onThreat` and `SecurityGate` work with them. They are in `SecurityThreat.standard`, so
  the default stays the same.
* **Changed:** if you set `threats` without them, `onSecurityEvent` and `startReporting` no
  longer run and send those six. Before, they always did.
* `checkAllThreats` also returns `vpn`, `passcodeNotSet` and `devMode`.
* `onOngoingCall` tells a later listener about a call that is already running.
* Add `SensitivePage`, which protects the screen while a page is open and turns the
  protections off when the last such page closes. `ScreenProtection` lists them.
* `configure` now also works after the checks have started: `SecurityGate`,
  `onSecurityEvent`, `onThreat` and the screen protections follow the new values.
* Debug builds say in the console when `appIntegrity` or `outdatedSystem` misses its values
  and so can never lock.
* **Changed:** turning off a protection that an open `SensitivePage` needs leaves it on.
* Fix iOS: other keyboards stayed blocked after the Flutter engine stopped in an app that is
  only partly Flutter.
* README: add "Start here", and move how each check works to `doc/how_it_works.md`.

## 1.2.0

* Add `setThirdPartyKeyboardBlocking` for iOS, and the optional check `untrustedKeyboard`
  with `SecurityConfig.trustedKeyboards` for Android. The Android manifest adds a
  `<queries>` entry for keyboards.
* Add a complete example in `example/lib/secure_app.dart`.

## 1.1.0

* Add the optional check `trafficInterception`: a proxy and, on Android, certificate
  authorities that were added to the device.
* Document what your app has to do itself, by the OWASP Mobile Top 10, with packages that
  can help.
* Add the optional check `insecureSettings`: backup, plain http, exported components and
  file sharing in the settings of your own app. `SecurityConfig.acceptedSettings` leaves
  out what you need.
* `deviceBinding`, `deviceIdChanged` and `obfuscationIssues` no longer run by default,
  because honest users and builds cause them. Add them to `SecurityConfig.threats` to
  keep them.
* `SecurityConfig.recheckInterval` is 30 seconds by default instead of never. Set it to
  null for the old behavior.
* Fix false `hooks` reports for apps with "friday" in their name, and on Android after
  a library that the app has open was updated.
* Fix false `root` and `hooks` reports for iOS apps on a Mac.
* Android: `hooks` also finds a replaced `SystemProperties.get`, and names each replaced
  method once.
* Android: `root` and `emulator` read the system properties in C++, and also find a
  device whose names were changed in Java only. `hooks` watches the methods that `vpn`,
  `adb` and `secureHardwareMissing` rely on.
* Fix false `appIntegrity` reports for iOS apps with an App ID prefix that is not their
  team ID.
* Android: `scanForMalware` sees every app with an icon in the launcher. The package's
  manifest adds a `<queries>` entry for them, also if you do not use the scan.

## 1.0.0

* Require Android 11 (API level 30) and iOS 18 or later.
* Add VPN detection for Android and iOS with `checkVpn` and `onVpnChanged`.
* Add an optional screen lock check for Android and iOS with `checkPasscode` and
  `onPasscode`.
* Add an optional developer mode check for Android with `checkDevMode` and
  `onDevMode`. It is always `unknown` on iOS.
* Add optional screenshot detection for iOS and Android 14 or later with
  `onScreenshot`, and blocking for Android with `setScreenshotBlocking`. Blocking on iOS is
  available with `iosSecureField`, which relies on undocumented behavior.
* Add optional screen recording detection for iOS and Android 15 or later with
  `onScreenRecording`, and a black cover for iOS with `setScreenRecordingCover`.
* Add 17 optional threat checks with `checkThreat`, `checkAllThreats` and
  `onThreat`: root and jailbreak, hooks, debugger, emulator, app integrity,
  unofficial store, secure hardware, device binding, reinstall, time spoofing,
  ADB, obfuscation, multi-instance, unsecure Wi-Fi, location spoofing,
  automation and bootloader. The bootloader check
  downloads Google's list of revoked attestation keys.
* Find hooks without a known name by checking for code that was changed in memory,
  and read the system with direct system calls on Android, in C++.
* Find functions that were replaced without a change to their code, read the signature
  from the APK or the iOS app itself, and find TrollStore, hidden libraries and
  certificates mounted over those of Android. Code made in memory is no longer enough
  to report `hooks` on iOS.
* Add `SecurityConfig.threats` to choose the checks, and three optional ones:
  `untrustedAccessibility`, `biometricsChanged` and `outdatedSystem`.
* Add optional `SecurityConfig.recheckInterval`, `SecurityGate`, `startReporting`,
  `copySensitive` and `setAppSwitcherCover`.
* Add optional `setObscuredTouchBlocking` and `setNativeWindowProtection` for Android.
* `locationSpoofing` also works on iOS, if the app has the location permission.
* Add `onSecurityEvent`, one stream with the results of all the checks.
* Add optional server verification with Play Integrity and App Attest through
  `SecurityConfig.serverVerification`, and `ThreatStatus.source`.
* Add `scanForMalware`, `onOngoingCall`, `setOverlayBlocking` and
  `setScreenControlBlocking` for Android, and `isScreenshotBlocked`.
* Add optional certificate pinning with `AppSecurityHandler.pinnedHttpClient`, by
  server key (`pins`) or by certificate authority (`authorities`).
