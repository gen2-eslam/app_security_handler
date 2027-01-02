# Security testing lab

The unit tests of the [Android request checks](android_ipc_security.md) and of the
[deep link checks](deep_link_security.md) use a fake Android. The lab in `security_lab/` runs the
same checks on a real one, with two small apps that talk to each other.

It is not part of the published package, and nothing in the package needs it.

## What it contains

| Part | What it is |
|---|---|
| `protected_app/` | A small Flutter app, `com.appsecurity.lab.protected`. It uses the code of the two pages above, and prints what the checks decide. It also has mistakes on purpose, such as an activity without a check, to compare |
| `companion_app/` | A small Kotlin app, `com.appsecurity.lab.companion`. It sends one of a fixed list of requests. It asks for no permission and keeps no file |
| `scenarios.json` | What is sent, and what must happen. Every line names the page that makes the claim |
| `run.sh`, `run.dart` | Build, install, run, compare, uninstall |
| `reports/` | One report for each run, not in Git. `sample.json` is the run below |

## Rules

- Only these two apps. The companion has the name of its only target in its code, and no way to
  give it another one.
- Only an emulator, or a device that is only for tests. Never install the protected app on a device
  that you use: it is open on purpose.
- Only made-up data.
- The runner changes no setting, needs no root, and reads only the log of the two apps. At the end
  it uninstalls them.
- Do not publish the two apps.

## Run it

You need Flutter, the Android SDK with `adb`, and a debug key (`~/.android/debug.keystore`, which
Android Studio and Flutter make).

```sh
adb devices
security_lab/run.sh emulator-5554          # everything, about 7 minutes
security_lab/run.sh emulator-5554 build    # only builds
security_lab/run.sh emulator-5554 test     # only tests what is built

# Without the network, if the computer has built the example app before:
LAB_GRADLE_ARGS=--offline security_lab/run.sh emulator-5554
```

| Result | Meaning |
|---|---|
| `pass` | Every expected line appeared, and none that must not |
| `fail` | Another answer, a line that must not appear, or a crash |
| `blocked` | It could not start, for example on an older Android |
| `inconclusive` | No answer. This is never a pass |

The exit code is 0 only if all pass, 1 if one fails, and 2 if one is blocked or inconclusive.

Silence is no proof. So each scenario also waits for a line that must appear. For example, an open
receiver shows that the broadcast that `InternalReceiver` does not get was delivered.

## Results

Run on 2027-01-02: Android 17 (SDK 37), emulator `sdk_gphone64_arm64`, `user` build of
Android. Both apps in release mode, signed with the debug key.
**65 pass**, none failed, blocked or inconclusive.

| Scenario | Kind | Requirement | Result |
|---|---|---|---|
| `intent-valid` | positive | A valid intent is accepted | pass |
| `intent-valid-optional-extra` | positive | A named optional extra is accepted | pass |
| `intent-unknown-action` | negative | Another action is rejected | pass |
| `intent-unknown-extra` | negative | An extra that is not named is rejected | pass |
| `intent-wrong-type` | negative | An extra of another type is rejected | pass |
| `intent-out-of-range` | negative | A number outside the range is rejected | pass |
| `intent-long-text` | negative | A text that is too long is rejected | pass |
| `intent-parcelable-in-named-extra` | negative | An object of a class that the app does not have is rejected without a crash | pass |
| `intent-parcelable-in-other-extra` | negative | The same in an extra that is not named | pass |
| `intent-grant-flag` | negative | A flag that gives access to a file is rejected | pass |
| `intent-selector` | negative | A selector is rejected | pass |
| `intent-foreign-package` | negative | An intent that names another package is rejected | pass |
| `sender-shared` | positive | Since Android 14 a sender that shows who it is can be checked (isFromPartner) | pass |
| `sender-not-shared` | negative | A sender that does not show who it is stays unknown | pass |
| `internal-from-own-app` | control | The app itself can open its activity that is not exported | pass |
| `internal-from-companion` | negative | Android refuses it to another app | pass |
| `forward-valid` | positive | A valid intent in an intent is forwarded | pass |
| `forward-to-internal` | negative | forward refuses an activity that is not exported, also if it is a target | pass |
| `forward-to-other-app` | negative | forward refuses an activity that is no target | pass |
| `forward-grant-flag` | negative | forward refuses an intent that gives access to a file | pass |
| `forward-not-an-intent` | negative | Another object in place of the intent is rejected | pass |
| `forward-file-other-action` | negative | With another action than SEND, a forwarded file address gives no access | pass |
| `forward-file-send` | positive | With ACTION_SEND, Android itself adds the access when the app starts the forwarded intent | pass |
| `share-file-of-companion` | positive | A file that another app shares is accepted and can be read | pass |
| `share-file-without-flag` | positive | The same if the sender sets no flag, because Android adds it | pass |
| `share-file-of-app-itself` | negative | contentOfOtherApps refuses a file of the app itself | pass |
| `share-file-of-app-with-user` | negative | The same with a user ID before the name of the provider | pass |
| `share-file-path` | negative | A file: address is refused | pass |
| `start-normal` | positive | A normal start is accepted and opens the first page | pass |
| `route-plain-activity` | control | A usual FlutterActivity opens the page that another app names in the extra route | pass |
| `route-intent-policy` | negative | MainActivity of the page does not open it | pass |
| `route-no-initial-route` | negative | getInitialRoute = null does not open it either | pass |
| `event-before-dart` | positive | A rejection before Flutter runs reaches Dart: stream and callback | pass |
| `event-while-running` | positive | A rejection while the app is open reaches Dart | pass |
| `event-limit` | positive | Of 30 rejections before Dart listens, Dart gets 20 | pass |
| `link-implicit` | positive | A link that Android resolves by the intent filter is accepted | pass |
| `link-valid` | positive | A valid link passes the native and the Dart check | pass |
| `link-valid-while-running` | positive | The same while the app is open | pass |
| `link-bad-query` | negative | IntentPolicy does not check the query, and DeepLinkPolicy rejects it | pass |
| `link-bad-host` | negative | Another host is rejected before Dart gets the link | pass |
| `link-user-name` | negative | A user name that hides the host is rejected | pass |
| `link-dart-only-valid` | positive | Without a native check, Dart accepts a valid link | pass |
| `link-dart-only-host` | negative | and rejects another host | pass |
| `link-dart-only-dots` | negative | and .. in the path | pass |
| `link-dart-only-parameter` | negative | and a parameter that is not named | pass |
| `service-trusted` | positive | The companion with its name and certificate may call the service | pass |
| `service-other-certificate` | negative | The same name with another certificate is rejected | pass |
| `service-other-name` | negative | The right certificate with another name is rejected | pass |
| `messenger-trusted` | positive | Messenger: the companion is accepted by sendingUid | pass |
| `messenger-other-certificate` | negative | Messenger: another certificate is rejected | pass |
| `own-process` | positive | In the own process, checkUid allows | pass |
| `check-on-plain-thread` | negative | check does not allow on another thread (one without a Looper) | pass |
| `check-on-main-thread` | negative | check does not allow on another thread (the main thread, a call from the own process) | pass |
| `check-on-handler-thread` | negative | check does not allow on another thread (a HandlerThread) | pass |
| `check-in-onbind` | negative | check in onBind does not allow a caller that is not trusted | pass |
| `check-in-messenger` | negative | check in handleMessage does not allow a caller that is not trusted | pass |
| `provider-trusted` | positive | The companion may read the provider | pass |
| `provider-other-certificate` | negative | Another certificate may not | pass |
| `provider-own-process` | positive | The app itself may always read it | pass |
| `provider-file` | positive | A file in the shared folder can be read | pass |
| `provider-file-outside` | negative | A file outside it, with an encoded slash, cannot | pass |
| `broadcast-own` | positive | InternalReceiver gets a broadcast of the app itself | pass |
| `broadcast-own-bad` | negative | and its policy still checks the extras | pass |
| `broadcast-companion` | negative | InternalReceiver does not get that of the companion. An open receiver gets it, so it was delivered | pass |
| `settings-real-manifest` | positive | insecureSettings finds the mistakes of a real manifest, and not the correct parts | pass |

`control` shows what happens without the protection, or that a part works at all.

### A mistake that the lab found

In the first run, four scenarios failed: `check-on-main-thread`, `check-on-handler-thread`,
`check-in-onbind` and `check-in-messenger`. `CallerPolicy.check()` promised `callerUnknown` on a thread
that runs no Binder call, and there it allowed every app. Android's `Looper.loop()` calls
`Binder.clearCallingIdentity()`, and after that `Binder.getCallingUidOrThrow()` names the app itself and
does not throw. The unit tests could not see it, because they use a fake Android. It was corrected before
any release, and the table is the run after that.

### What else the lab found out

- A usual `FlutterActivity` opens the page that another app names in the extra `route`. Both fixes
  stop it: `IntentPolicy` with `removeUnknownExtras`, and `getInitialRoute` that returns null.
- `IntentPolicy.forward` returns an intent without flags. But if it is an `ACTION_SEND` with a file,
  Android adds the access when the app starts it. In `forward-file-send` the companion then reads a
  file of the protected app that it could not read before. That needs a policy that names the app's
  own provider. So do not name it: use `UriRule.contentOfOtherApps()`.
- An object of an unknown class in place of a number is `malformed` and not `invalidExtra`.
- `insecureSettings` finds `exported`, `exportedPath`, `undefinedPermission` and `normalPermission` in
  a real manifest.
- Dart also gets rejections from before it listens, up to 20.

## Limits

- **Only one version of Android.** What the package does differently on Android 11 to 16 was not
  run, such as `InternalReceiver` with a permission, and the objects in extras before Android 13.
- Only an emulator, and no device of a manufacturer.
- **No iOS.** An iOS app gets no intents, services or broadcasts. Its request checks have XCTest
  tests.
- Both apps have the same certificate. "Another certificate" is a policy with a hash that no
  certificate has, and not an app with another key. The lab does not test `signature` permissions.
- The companion has an icon, and the package can see all apps with an icon. So the lab does not show
  that Android makes a caller without one visible.
- Not tested: `PendingIntent`, windows over the app, verified App Links, apps that share a UID, and a
  changed key.
- A pass shows that this request had this result. It does not show that no other one gets through.
