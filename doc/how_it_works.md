# How it works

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
| Root | Android | `su` and `magisk` files, also in the folders of `PATH`, root apps, build tags, system properties and mounts |
| Jailbreak | iOS | Known files, writing outside the sandbox, and mounts |
| Hooks | Both | Code that was changed in memory, loaded libraries, where they are from, and Frida's port, and on Android thread names, open files, Xposed classes and Java methods that give another answer than the system |
| Memory | Both | The list of the process's memory, the list of loaded libraries, and where the package's own system functions lead |
| Debugger | Both | `TracerPid` of every thread and `Debug` on Android, `P_TRACED` from the kernel on iOS |
| Emulator | Android | Names of the hardware, files, system apps, `GL_RENDERER` and sensors |
| Emulator | iOS | The Simulator, and for virtual iPhones a file, `hw.model`, `kern.hv_vmm_present` and Metal |
| Bootloader | Android | The root of trust in a hardware key attestation, checked up to Google's root, for the app's own name and against Google's list of revoked keys |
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
| Traffic interception | Android | `ConnectivityManager.getDefaultProxy`, and the authorities in `AndroidCAStore` that are not from the system |
| Traffic interception | iOS | `CFNetworkCopySystemProxySettings` |
| Keyboard | Android | The current input method, and the store that installed it |
| Keyboard blocking | iOS | `application(_:shouldAllowExtensionPointIdentifier:)`, added to the app's delegate |
| App settings | Android | `FLAG_ALLOW_BACKUP`, `NetworkSecurityPolicy` and the exported components |
| App settings | iOS | `NSAppTransportSecurity` and `UIFileSharingEnabled` in `Info.plist` |
| Native windows | Android 10+ | `WindowInspector`, each time a window loses the focus |
| App switcher | Android 13+ | `Activity.setRecentsScreenshotEnabled` |
| App switcher | iOS | A black `UIWindow` while the scene is not active |

## One engine

```
SecurityCallbacks ─┐
onSecurityEvent ───┤
onThreat ──────────┼─> one StatusMonitor per threat ─> server verdict, or the native check
SecurityGate ──────┤
SecurityReporter ──┘
```

Each threat has one monitor, which starts with the first listener and stops with the last. It repeats
the check, joins calls that overlap, and drops an answer that belongs to an older configuration.
`SecurityMonitoring`, behind `initialize`, is one more listener: it only remembers the last state of
each threat to tell `detected` from `updated` and `resolved`. `checkThreat` and `checkAllThreats` ask
directly, because their answer has to be fresh. `RiskPolicy` calculates and asks nothing.

| Who decides | What |
|---|---|
| The device | The local checks. Someone who controls it can change them |
| Your server | The verdict on a proof by Google or Apple, and every request |
| Your app | What a result leads to. The package locks nothing without `SecurityGate` |

## When a part of a check cannot run

A check on Android asks each of its sources by itself. A finding of one source counts, whatever
happens to the others. If nothing was found and one source failed, the result is `unknown`. On iOS
a list that the system does not give has the same effect. So `notDetected` means that every source
answered, except where [limits](limits.md) says otherwise.

The Android part adds the `ACCESS_NETWORK_STATE`, `DETECT_SCREEN_CAPTURE`,
`DETECT_SCREEN_RECORDING` and `HIDE_OVERLAY_WINDOWS` permissions, which Android grants without asking the
user. It also adds `<queries>` entries for accessibility services, keyboards and apps with an
icon in the launcher, and launchers themselves, even if you do not use `untrustedAccessibility`, `untrustedKeyboard`
or `scanForMalware`.

## Adding a check

1. Write a class that implements `ThreatDetector` on Android, iOS or both.
2. Register it in `ThreatChecks` of that platform.
3. Add its name to `SecurityThreat`. There you also say whether it `repeats` while the app is
   open and whether your server can decide it (`byServer`). To run it by default, add it to
   `standard`.

A platform that does not have the check answers `unknown`. A check that announces changes
itself is registered in `AppSecurityHandlerPlugin` instead.

## Adding a screen protection

1. Write a class that turns it on and off.
2. Register it in `ScreenProtections` on Android, iOS or both.
3. Add its name to `ScreenProtection`, and to `standard` if every sensitive page should have it.

`SensitivePage`, the testing mode and the cleanup when Flutter stops then work without more
code. A platform that does not have it answers false.
