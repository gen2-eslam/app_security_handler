# Limits

What the package cannot see or do, and what can cause a false alarm.

## Read this before you block a user

Treat the result as a risk signal, not proof. Log it on your server with other
signals instead of blocking the user on it alone.

- Callbacks, `RiskPolicy` and `SecurityGate` run in the app. A changed app can skip them.
- A `SecurityUpdate` tells when something changed. Before a sensitive action, ask again.
- `ContinuousVerification` uses timers, which stop while the system suspends the app. It asks again
  when the app returns.
- The time in `checkedAt` comes from the device's clock. Your server has to use its own.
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
  proof, use [server verification](server_verification.md) too.
- `code:` in the details of `hooks` means that code in memory differs from its file,
  for example `code:libc.so`. That finds hooks of tools without a known name. A tool
  in the kernel can hide the change.
- `table:` and `method:` in the details of `hooks` mean that a function now leads to
  other code, for example `method:File.exists`. Only some Java and Objective-C
  methods are watched. An SDK in your app that hooks functions can cause this too.
- No `method:` in the details of `hooks` does not mean that no Java method was replaced.
  On Android 17, Frida left the method alone and changed code in `libart.so` that many
  methods share. That is reported as `code:libart.so`, without the name of the method.
- `memoryTampering` does not see that someone only reads the memory, or changes your app's data. It
  has [limits of its own](memory_integrity.md#what-it-cannot-do).
- `answer:` in the details of `hooks` means that Java and the system gave different answers
  to the same question, for example `answer:File.exists`. Only `File.exists` and
  `SystemProperties.get` are compared, for the files of root tools and a few properties. A
  replaced method that still gives the right answers, or that fails, is not found this way.
- `uncheckedCode:` only names important libraries. Another one whose file the app cannot read is left out
  without a sign, because honest devices can have those.
- On iOS, `code:generated` is only reported together with another finding, because
  iOS itself can make code in memory.
- `changedCodeAllowed` in the details of `debugger` on iOS means that iOS accepts
  changed code in the app. A debugger causes that, and so do many jailbreaks.
- `apk:` in the details of `appIntegrity` is a certificate read from the APK file, and
  `signature:` is the team in the signature of the iOS app.
- The iOS checks for hidden files and libraries, and a writable system volume, have not been
  tested on a real device with a jailbreak. TrollStore does not support iOS 18, which this
  package needs, so its check has not been tested and is not expected to find anything there.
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
- `bootloader` can be fooled by a real statement from another, clean device that runs your app
  too. Your server can make that harder, but not impossible, see
  [server verification](server_verification.md#key-attestation).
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
- `emulator` also reports Google Play Games on PC, which honest users play on. If your
  app supports it, leave `emulator` out of the threats that lock the app.
- If the graphics driver gives no name, `emulator` can still be `notDetected`, without having seen the
  driver.
- `renderer:` in the details of `emulator` is only for drivers that no phone or Chromebook is
  known to have. An emulator that uses another driver, or that changes the name, passes.
- On iOS, the signs of a virtual iPhone (`file:`, `board:`, `virtualMachine` and `noGpu`)
  come from public descriptions and have not been tested on one, so they are
  only reported as `unknown`. Its owner can hide them all.
- Some protection SDKs unpack their own library in memory. `hooks` then reports `library:memory`
  on every device, so test your release build before you lock because of it.
- `mount:module` on Android has only been tested with a mount made by hand
  [on an emulator](device_testing.md#a-confirmed-result-android-17-emulator--single-signs-of-root), and
  `mount:/usr/lib` on iOS not on a jailbroken device. Tools that hide root from an app also remove such
  mounts for it.
- `file:` in the details of `root` on Android needs a folder that apps may look into. On a test build of
  Android 17, `/system/xbin` is closed to apps, so its `su` was not reported. The check cannot tell that
  from a file that is not there.
- On Android devices with pages of 16 KB, a library that was made for pages of 4 KB is copied into
  memory. `hooks` cannot compare the code of such a copy with its file.
- On iOS, `hooks` knows the libraries inside the app only by their exact names, so that an honest
  name does not lock the app. A hooking library that was renamed there is not found by its name.
- A security SDK in your app that attaches to its own process, to keep debuggers out, is reported as
  `debugger` with `native` on Android. Test your release build with it.
- `appIntegrity` on Android reads signatures of version 2 and later from the APK file. An app that is
  only signed with version 1 is `unknown` with `noApkCertificate`.
- `appIntegrity` compares the base APK. Android itself refuses to install a split APK that is signed
  by someone else.
- `trustedAndroidBootKeys` says which system started, and not that nobody attacked it since. Keep
  `root` and `hooks` too.
- `mount:writable` in the details of `root` has not been tested on many real devices. A test
  build of Android whose system was made writable with `adb remount` is reported too.
- roothide gives its files random names, so `root` only finds it on iOS by a library that it
  loaded into the app, or by another sign.
- On iOS, the team ID is read from the app's own signature. If that cannot be read, it
  comes from the Keychain group, where some old apps have another prefix.
- `root` is `unknown` for an iOS app on a Mac, which has files that only a jailbreak has
  on an iPhone.
- On iOS, apps from an alternative marketplace in the EU are not reported by
  `unofficialStore`, and `deviceIdChanged` can also change with test builds.
- `root` and `unofficialStore` are `unknown` in the iOS Simulator.
- `biometricsChanged` compares with its first check, so it cannot see an earlier change.
  On Android it only sees strong (class 3) biometrics, and removing one of several does
  not count. On iOS it does, but Apple says a major iOS update can rarely look like a
  change too.
- `ongoingCall` is only on Android. It cannot tell who is calling or whether the user is being tricked.
- `unofficialStore` on Android reports an app that ADB installed, whatever installer it named. An app
  from before an update to Android 11 has no record of that. Someone with root can change the record.
- `untrustedAccessibility` also reports an honest app that was not installed from a
  store. It cannot see malware that came from the store or with the system.
- `scanForMalware` compares what Android says about other apps. It does not read their code
  or memory, and with `trustedInstallers` it does not judge apps from those stores. New
  malware often changes its name, file and certificate, so block lists alone miss it.
- Many honest devices no longer get updates. Set the minimum for `outdatedSystem` low.
- With `setNativeWindowProtection`, a dialog is open for a moment before it is protected.
  Popups that never take the focus are not covered.
- On Android, `copySensitive` cannot remove the text while the app is in the background.
  It does so when the user returns, and not at all if the app was closed.
- `trafficInterception` only tells you that someone could read the traffic. Companies,
  schools and some ad blockers use a proxy or a certificate too. To stop it, use
  [certificate pinning](certificate_pinning.md).
- `trafficInterception` does not see a proxy on the router or in a VPN, and on iOS not a
  certificate that the user added. A certificate that was mounted over those of Android is
  reported by `root` instead, as `mount:cacerts`.
- `untrustedKeyboard` trusts every keyboard from the store and the system, and those can
  send what is typed to their maker too.
- `insecureSettings` does not see which files a backup leaves out, or http that Android
  allows for single domains. Android also says that http is not
  allowed as soon as one domain forbids it. The [audit](application_security_audit.md) reads the file itself.
- An exported part can be safe if it checks its callers. `undefinedPermission` only knows permissions that
  start with the name of your app.
- `setObscuredTouchBlocking` ignores touches that go through another window, and not those beside it.
  `setOverlayBlocking` hides the other windows, from Android 12.
- Nothing looks at links, web views, intents or callers by itself. Your app has to pass them to
  [the policies](callbacks.md#callbacks-that-are-no-threats).
- The http settings do not apply to Dart's `HttpClient`, which can always use plain http.
  [`pinnedHttpClient`](certificate_pinning.md) refuses it.
- `SecurityGate` hides the app from an honest user on a bad device. With `verification` too, someone
  who controls the device can remove it, so it is not a security boundary.
- `RiskPolicy` runs on the device and can be changed there. Let your server decide about anything
  that matters.
- `proveRequest` proves that a genuine app sent this request. It does not prove that the user wanted
  it: malware that taps for the user causes a genuine request too.
- Nothing can stop someone from photographing the screen with another device.
