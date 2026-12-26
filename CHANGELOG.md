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
