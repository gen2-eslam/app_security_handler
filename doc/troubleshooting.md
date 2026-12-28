# Troubleshooting

## The app does not build

| Message | Fix |
|---|---|
| `minSdkVersion ... cannot be smaller than version 30` | Set `minSdk = 30` in `android/app/build.gradle.kts` |
| The plugin requires a higher minimum iOS deployment version | Set the deployment target to 18.0 in Xcode and in the `Podfile` |
| The current Dart SDK version does not match | Update Flutter: the package needs Dart 3.13.5 |
| CMake or the NDK was not found | Install both in Android Studio, under *SDK Manager > SDK Tools* |

## A check is always `unknown`

Print `status.details` and look it up in [checks](checks.md#read-a-result). The usual reasons:

- `appIntegrity` or `outdatedSystem` did not get its values: `notConfigured`.
- The platform does not have the check: `notSupported`.
- `locationSpoofing` has no location permission: `noPermission`.
- `bootloader` with `expiredCertificate`: the clock of the device can be wrong.
- The check gave no answer for 30 seconds: `timeout`.
- `bootloader` has no `INTERNET` permission or no network: `noRevocationList`.
- `screenshot`, `screenRecording` and `ongoingCall` only work with streams: `onlyEvents`.

## My own app is reported

| Check | Usual reason |
|---|---|
| `debugger`, `obfuscationIssues` | A debug build. Try a release build |
| `emulator`, `secureHardwareMissing` | An emulator |
| `unofficialStore` | The app was installed from the computer and not from the store |
| `appIntegrity` with `certificate:` | The hash is not the one of the key that signed this build. A debug build has the debug key, and Google Play has its own |
| `insecureSettings` with `backup` | Android backs up apps by default. Set `android:allowBackup="false"` |
| `hooks` with `code:`, `table:` or `method:` | An SDK in your app that changes system code. Compare with the [example app](../example/README.md) |

## `SecurityGate` does not lock

- The app runs in `SecurityMode.testing`. With `SecurityMode.fromBuild` every debug build does. To
  try the lock, run `flutter run --dart-define=SECURITY_MODE=production`.
- The check misses its values. The debug console says so.
- `screenshot` is ignored, because it never ends.

## Screenshots are not blocked

- The app runs in `SecurityMode.testing`, where `set...` methods return false.
- On iOS, `setScreenshotBlocking` needs `iosSecureField: true`.
- A dialog of another plugin is open. Use `setNativeWindowProtection` too.

## Every request fails with a pinned client

- `Host is not pinned`: the host is not in `pins` or `authorities`. Redirects to another host need
  an entry too.
- `Public key mismatch`: the pin is wrong or the key changed. Make the pin again
  [as described](certificate_pinning.md#pins-your-own-key), without a proxy.
- `Only https is allowed`: the address starts with `http://`.
- A plain `HandshakeException`: the certificate is not from a listed authority.

## Something else

Open an [issue](https://github.com/gen2-eslam/app_security_handler/issues) with the device, the
system version, the version of the package, the name of the check and its `details`. `details` can
name apps on the device, so remove what you do not want to share.
