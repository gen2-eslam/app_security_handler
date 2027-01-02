# Test plan for real devices and TestFlight

The goal is to answer two questions before any app blocks a user because of the results:

1. Is there a false alarm on an honest device? **This one matters most.**
2. Do the checks really find something on a compromised device?

The order: preparation, then honest devices, then TestFlight and Google Play, then compromised
devices. If a false alarm shows up at any stage, write it down, and do not go on to publishing
before it is solved.

## 1. Devices

| Device | Why | Required? |
|---|---|---|
| An honest iPhone, iOS 18 or later | `code:` has never been tested on an iPhone | Yes |
| A second iPhone with another iOS version, one of the two preferably on the latest | The code of the system differs between versions | Yes |
| An honest Pixel | Android without changes by the maker | Yes |
| An honest Samsung and an honest Xiaomi | Changes by the maker are the most common reason for a false alarm | Yes |
| Android 11 or 12 | The oldest supported versions | Preferred |
| A phone with pages of 16 KB, and one with 4 KB | Memory is compared page by page. Show the size with `adb shell getconf PAGE_SIZE` | Preferred |
| Android without Google Play, such as a new Huawei | Play Integrity gives no proof there | If you have such users |
| A custom system, such as GrapheneOS or LineageOS | For `trustedAndroidBootKeys` and `acceptCustomAndroidSystem` | If you accept them |
| A Mac with an Apple chip | The fix for `root` on a Mac has only been tested with unit tests | If your app is available on the Mac |
| Android with root (Magisk or KernelSU) | To test the detection | Preferred |
| An iPhone with iOS 18 or later and a jailbreak | To test the detection | If you have one |

Do not root or jailbreak your main phone. Unlocking the bootloader erases everything on the
device, and can stop banking apps from working.

## 2. Preparation

Use your own app if you can, because the SDKs in it may be what causes a false alarm. If you use
the example app (`example`), some things are missing that change the results:

| Missing in the example | What you see without it | What to do |
|---|---|---|
| The hash of the Android certificate | `appIntegrity: unknown` with `notConfigured` | Pass it when you build, as below |
| The location permission | `locationSpoofing: unknown` with `noPermission` | Test this check in your own app |
| A release signature on Android | Google Play refuses the file | Add your own upload key |

The example runs every check, also those that are not in `standard`, and repeats the ones that can
change every 10 seconds.

Always build in release mode with obfuscated names. A debug build always shows `debugger` and
`obfuscationIssues`.

```bash
cd example && flutter build apk --release -t lib/all_checks.dart --obfuscate --split-debug-info=build/symbols --build-name=1.0.0 --build-number=1
```

For `appIntegrity` to work on Android, add `--dart-define=ANDROID_CERT_HASHES=<hash>` to the build
command. For more than one hash, put a comma between them, without spaces. This is the hash of the
debug key on your computer, which signs the example for now:

```bash
keytool -exportcert -alias androiddebugkey -keystore ~/.android/debug.keystore -storepass android | openssl dgst -sha256 -binary | base64
```

For the Google Play version, use the hash of Play App Signing from the Play Console, as in
[getting_started.md](getting_started.md#where-to-find-the-values).

On iOS, the bundle ID and the team ID are in `example/lib/all_checks.dart`, the same as in the Xcode
project. If you change the team, add `--dart-define=IOS_TEAM_ID=<team>`. If you change the bundle ID
or the package name, change it there too, or you will see `appIntegrity: detected`.

Install it on the connected phone:

```bash
adb install -r example/build/app/outputs/flutter-apk/app-release.apk
```

After the installation, unplug the cable and open the app from its icon.

## 3. Honest devices

On each device:

1. Open the app, wait 30 seconds and take a picture of the screen.
2. Close the app completely and open it again, **5 times**. Memory problems can show up once and
   then disappear.
3. Send it to the background for a minute, return, and press `Check now`.
4. Leave it open for 10 minutes and use it, and watch whether any result changes.
5. Restart the phone and repeat step 1.
6. Repeat step 1 after every update of the system or of Google Play services.

### Expected results

| Check | Android (`adb install`) | iOS (TestFlight) |
|---|---|---|
| `root` | `notDetected` and not `noMounts` | `notDetected` and not `noMounts` |
| `hooks` | `notDetected` | `notDetected` |
| `memoryTampering` | `notDetected` | `notDetected` |
| `debugger` | `notDetected` | `notDetected` |
| `emulator` | `notDetected` | `notDetected` |
| `secureHardwareMissing` | `notDetected` | `notDetected` |
| `bootloader` | `notDetected` and not `expiredCertificate`, and it needs a network | `unknown` |
| `appIntegrity` | `notDetected` if you passed the hash, and not `noApkCertificate` | `notDetected` |
| `unofficialStore` | `detected`, which is normal because it is not from the store | `notDetected` |
| `adb` | `detected` if USB debugging is on | `unknown` |
| `obfuscationIssues` | `notDetected` | `notDetected` |
| `automation` and `multiInstance` | `notDetected` | `unknown` |
| `timeSpoofing` | `notDetected`, or `unknown` before Android 13 | `unknown` without `trustedTime` |
| `outdatedSystem` | `detected` below Android 14, because the minimum of the example is 34 | `detected` below 18.7 |
| `trafficInterception` | `notDetected` | `notDetected` |
| `untrustedKeyboard` | `notDetected` | `unknown` |
| `insecureSettings` | `detected` with `backup`, because the example did not turn off the backup | `notDetected` |

On Android 17, `adb` answers `unknown` instead of `notDetected`.

**A false alarm that stops the release:** any `detected` for `root`, `hooks`, `memoryTampering`, `debugger`,
`emulator` or `appIntegrity` on an honest device.

## 4. TestFlight

This is the most important test, because the Simulator does not run the code with the same signing
and encryption.

1. In [App Store Connect](https://appstoreconnect.apple.com), create a new app with the same bundle
   ID. If Apple refuses `com.appsecurity.appSecurityHandlerExample`, change it in Xcode to one of
   your own.
2. Build the file:

   ```bash
   cd example && flutter build ipa --release -t lib/all_checks.dart --obfuscate --split-debug-info=build/symbols --build-name=1.0.0 --build-number=1
   ```

3. Upload `example/build/ios/ipa/*.ipa` with Apple's Transporter app. Raise `build-number` for each
   upload.
4. Answer the question about encryption in App Store Connect, and add yourself to Internal Testing.
5. Install it from TestFlight on each iPhone, and repeat the steps of part 3.
6. On a Mac with an Apple chip, install the same build from TestFlight. Expected: `root: unknown`
   with `mac`, and `hooks: notDetected`.

Look closely at `hooks`:

| `details` | Meaning | What to do |
|---|---|---|
| Nothing, and `notDetected` | The check works | Go on |
| `code:` followed by the name of the app, `Flutter` or `App` | Apple's encryption confused the check | Stop the release and report the `details` |
| `code:` followed by a system library | This iOS version is different, or an SDK of yours changes the code | Try the example without the SDKs, and compare |
| `table:` or `method:` | A function leads to other code, probably because of an SDK | The same comparison |
| `hidden:` | A library that the system's list does not show | Write down the name and the iOS version |
| `unknown` | The check could not read the memory | Write down the iOS version and the device |

To compare, run the app from Xcode once. Expected: `debugger: detected`, and `unofficialStore:
detected` with `provisioningProfile`. `code:` can also appear if there are breakpoints, which is
normal.

**TestFlight does not fully replace the App Store.** We have not confirmed that Apple encrypts both
versions in the same way, so the first release on the App Store should only log the results, without
blocking anyone.

## 5. Google Play

1. Build the file:

   ```bash
   cd example && flutter build appbundle --release -t lib/all_checks.dart --obfuscate --split-debug-info=build/symbols --build-name=1.0.0 --build-number=1
   ```

2. Upload it to Internal testing in the Play Console, and install it from Google Play on an honest
   phone.
3. Expected: `unofficialStore: notDetected`. If you built with the hash of **Play App Signing** (not
   of the upload key), also `appIntegrity: notDetected`.
4. If `certificate:` or `apk:` appears in `appIntegrity`, the hash is probably wrong. See
   [getting_started.md](getting_started.md#where-to-find-the-values).

## 6. Changes that any user can make

Make them while the app is in the background, then return to it. The result should change by itself.

| Do this | Expected | After you undo it |
|---|---|---|
| Turn on a VPN | `vpn: detected` | `notDetected` |
| Turn on USB debugging (Android) | `adb: detected` | `notDetected`, or `unknown` on Android 17 |
| Join a Wi-Fi without a password (Android 12+) | `unsecureWifi: detected` with `open` | `notDetected` |
| Set the clock 10 minutes ahead (Android 13+) | `timeSpoofing: detected` | `notDetected` |
| Set a manual proxy in the Wi-Fi settings | `trafficInterception: detected` with `proxy:` | `notDetected` |
| Install a CA certificate, such as the one of Charles (Android) | `trafficInterception: detected` with `certificate:` | `notDetected` |
| Choose a keyboard that was installed from an APK file (Android) | `untrustedKeyboard: detected` with the name of the app | `notDetected` |
| Turn on `Block other keyboards` and type with a keyboard from the App Store (iOS) | The keyboard of the system appears instead | The other keyboard returns |
| Run a fake GPS (in an app that has the location permission) | `locationSpoofing: detected` | Stays `detected` until there is a real location |
| Take a screenshot | `Taken` goes up by one | – |
| Record the screen (Android 15+ or iOS) | `screenRecording: detected` | `notDetected` |
| Delete the app and install it again (iOS) | `deviceIdChanged: detected` | Until `trustCurrentDevice` |

Also try these once, if your app has them:

| Case | Look at |
|---|---|
| A work profile, a second user, or Xiaomi's cloned apps | `multiInstance` and `appIntegrity` |
| The app on an SD card that was made part of the storage | `hooks` and `unofficialStore` |
| Split screen, a second display or a foldable | The covers and `isScreenshotBlocked` |
| No network, then network again, with `serverVerification` | `source` goes from `fallback` to `server` |
| `serverVerification` with a used-up quota or a wrong project number | `onFailure` tells you, and the local checks answer |
| A release with a new signing key (Google Play) | `appIntegrity`. List every certificate that your supported Android versions can see |

To measure how long the checks take on a phone, run this in `example`. It prints a line with `BENCH`
for each check:

```bash
flutter run --profile -t lib/benchmark.dart
```

This runs the real native code of every check once and fails if one crashes or gives no answer:

```bash
flutter test integration_test
```

### The native code alone

These tests need no app. The first runs on a computer, with made-up lists of memory:

```bash
clang++ -std=c++17 -fsanitize=address,undefined -I android/src/main/cpp android/src/test/cpp/memory_map_test.cpp -o /tmp/memory_map_test && /tmp/memory_map_test
```

The second runs the real memory checks on a device, in a process of its own, and changes only the memory
of that process. `NDK` is the folder with `aarch64-linux-android30-clang++`:

```bash
FLAGS="-std=c++17 -fno-exceptions -fno-rtti -static-libstdc++ -Wl,-z,relro,-z,now"
$NDK/aarch64-linux-android30-clang++ $FLAGS android/src/test/cpp/native_probe_device_test.cpp -o /tmp/memory_test -llog
$NDK/aarch64-linux-android30-clang++ $FLAGS -shared -fPIC -fvisibility=hidden android/src/main/cpp/native_probe.cpp -o /tmp/libapp_security_handler.so -llog
adb shell mkdir /data/local/tmp/memory_test
adb push /tmp/memory_test /tmp/libapp_security_handler.so /data/local/tmp/memory_test/
adb shell 'cd /data/local/tmp/memory_test && ./memory_test ./libapp_security_handler.so'
adb shell rm -r /data/local/tmp/memory_test
```

Every line ends with `ok`, and the last one is `passed`.

## 7. Compromised devices

Only on test devices that you own, and download the tools from their official pages. Test each case
alone, and return to a clean state between two tests.

| Case | Expected |
|---|---|
| An unlocked bootloader without root | `bootloader: detected` with `unlocked` |
| Magisk with its normal settings | `root: detected` |
| A hidden Magisk (changed name and DenyList) | It may pass `root`. What matters is that `bootloader` stays `detected` |
| KernelSU or APatch | If the manager app is hidden, it may pass `root` |
| Frida attached to the app on Android | `hooks: detected` |
| LSPosed enabled for the app | `hooks: detected` |
| [Bypass Root Check Pro](https://github.com/Xposed-Modules-Repo/com.gauravssnl.bypassrootcheck.pro) enabled for the app | `hooks: detected` with `method:` and `code:libc.so` |
| A build signed with another key | `appIntegrity: detected` |
| An iPhone with a jailbreak | `root: detected`, and `hooks: detected` if tweaks run in the app |

The settings of Bypass Root Check Pro name a single app: `com.kimchangyoun.rootbeerFresh.sample`. If
LSPosed does not let you choose your app, make a test build of the example with that
`applicationId`, and do not publish it. The tool is old (Xposed API 100, February 2024), so new
versions of LSPosed (2.2.x) **fail to load it** (`failed to load module`). Use a version of its time,
such as JingMatrix LSPosed v1.10.1 zygisk.

`notDetected` here means a gap that has to be written down, not that the test failed. Tools that
hide themselves need [server verification](server_verification.md).

### A confirmed result (Android 14 emulator + Magisk + Zygisk)

The real Bypass Root Check Pro was tested, and it was really injected into the app through LSPosed
v1.10.1 (the log confirmed: "All root detection bypassed"). Our app reported:

- **`hooks: detected`** — `[method:File.exists, method:SystemProperties.get,
  method:ApplicationPackageManager.getPackageInfo, method:Runtime.exec, code:libart.so,
  code:libc.so, code:linker64]`. So it found the four changed functions and the changes in the
  native code.
- **`root: detected`** — although the tool was actively hiding the root, the check still saw it
  through direct system calls and the mounts (`/system_ext/bin/su`, `/debug_ramdisk/.magisk`,
  `mount`). The only difference is that the `app:` finding disappeared, because the tool hid the
  Magisk app from `getPackageInfo`.

This was on an emulator, so it still has to be confirmed on a real device. The test did not change
any check.

### A confirmed result (Android 17 emulator + single signs of root)

On 2 January 2027, a release build ran on the `userdebug` image of Android 17 (`default`, arm64), which
allows `adb root`. Each sign was made by hand, tested alone and then removed. No root tool was
installed, so this tests the signs and not Magisk or KernelSU themselves.

| State | `root`, always `detected` | Other checks |
|---|---|---|
| The image as it is | `build:test-keys`, `property:ro.adb.secure` | `debugger`, `hooks` and `appIntegrity` were `notDetected` |
| `adb root` | Nothing new | No change |
| A file from `/data/adb/modules` mounted over `/system/etc/hosts` | Also `mount:module` | No change |
| A `tmpfs` with the source `magisk` over `/system/etc/security/cacerts` | Also `mount` and `mount:cacerts` | No change |
| A writable `tmpfs` over `/system/xbin` | Also `mount:writable` | No change |
| SELinux turned off | Also `selinux:off` and `property:ro.debuggable` | No change |
| An empty file `/data/local/bin/su` | Also `file:/data/local/bin/su` | No change |
| `strace` attached to the app | Nothing new | `debugger: detected` with `native` |

What this does not show:

- The image has signs of root from the start, so `root` was never `notDetected` here. The result is the
  new detail in each row.
- The image has its own `/system/xbin/su`, which was **not** reported, because apps may not look into
  that folder there. See [limits](limits.md).
- Tools that hide root, real devices, KernelSU and APatch were not tested.

## 8. Write down the results

One line for each test, with the picture of the screen. Copy the `details` word for word, because
they are what identifies the problem.

| Date | Device | System | Installed from | Case | Check | Result | `details` | Expected? |
|---|---|---|---|---|---|---|---|---|
| | | | | | | | | |

## 9. When is it ready?

- [ ] No alarm that stops the release on any honest device, in every one of the launches.
- [ ] `hooks: notDetected` from TestFlight on two iPhones with different versions.
- [ ] `appIntegrity` and `unofficialStore` are right from TestFlight and Google Play.
- [ ] A normal Magisk and Frida were found.
- [ ] Every `unknown` has a known reason.
- [ ] The first App Store version logged the results for two weeks without blocking, and every
      `detected` in them was reviewed.

After that, start to block step by step, and with two findings together or with server verification,
not because of a single check.
