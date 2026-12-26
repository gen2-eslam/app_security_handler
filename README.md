# app_security_handler

Runtime security checks for Flutter apps. It detects a running VPN and
a missing screen lock on Android and iOS, and developer mode on Android. It reports screenshots, and it can pin your server's
certificate key. Every feature is optional: nothing runs until you use it.

## Usage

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

On iOS the status is always `unknown`. iOS 16 and later have a Developer Mode,
but Apple has no public API that tells an app about it.

### Screenshots

`onScreenshot` tells you that the user took a screenshot of your app.
`setScreenshotBlocking` stops screenshots and screen recording on Android, and on
iOS if you accept an undocumented method.

```dart
final subscription = security.onScreenshot.listen((event) {
  switch (event) {
    case ScreenshotEvent.taken:
      // Warn the user or log it.
    case ScreenshotEvent.unsupported:
      // Older than Android 14: you will not hear about screenshots.
  }
});

// On a sensitive screen. Without iosSecureField, nothing is blocked on iOS and
// the result is false there.
final blocked = await security.setScreenshotBlocking(
  enabled: true,
  iosSecureField: true,
);

// When the user leaves it.
await security.setScreenshotBlocking(enabled: false);
```

| Platform | Detect | Block |
|---|---|---|
| Android 14 and later | Yes | Yes |
| Android 7 to 13 | `unsupported` | Yes |
| iOS | Yes | Only with `iosSecureField: true` |

`iosSecureField` draws the app inside a secure text field, which iOS leaves out
of screenshots and recordings. The user still sees the app. Apple does not
document this use, so an iOS update can stop it without an error, and App Review
could object. Test it on a real device with each new iOS version. If you only
want public APIs, leave it out and use `setScreenRecordingCover`.

### Screen recording

`onScreenRecording` tells you whether the app is being recorded.
`setScreenRecordingCover` puts a black window over the app on iOS during a
recording. On Android, `setScreenshotBlocking` makes the recording black, and
the user still sees the app.

```dart
final subscription = security.onScreenRecording.listen((status) {
  switch (status) {
    case ScreenRecordingStatus.recording:
      // Warn the user, pause the video or log it.
    case ScreenRecordingStatus.notRecording:
      // Nothing is captured now.
    case ScreenRecordingStatus.unsupported:
      // Older than Android 15: you will not hear about recordings.
  }
});

// On a sensitive screen, such as a PDF.
await security.setScreenshotBlocking(enabled: true);   // Android
await security.setScreenRecordingCover(enabled: true); // iOS

// When the user leaves it.
await security.setScreenshotBlocking(enabled: false);
await security.setScreenRecordingCover(enabled: false);
```

Every new listener gets the current status first. The cover works without a
listener.

| Platform | Detect | Black recording |
|---|---|---|
| Android 15 and later | Yes | Yes, with `setScreenshotBlocking` |
| Android 7 to 14 | `unsupported` | Yes, with `setScreenshotBlocking` |
| iOS | Yes | Yes, with `setScreenRecordingCover`, or `setScreenshotBlocking` with `iosSecureField` |

## How it works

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

The Android part adds the `ACCESS_NETWORK_STATE`, `DETECT_SCREEN_CAPTURE` and
`DETECT_SCREEN_RECORDING` permissions, which Android grants without asking the
user.

## Limits

Treat the result as a risk signal, not proof. Log it on your server with other
signals instead of blocking the user on it alone.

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
- Screenshot blocking covers the Flutter activity. Activities opened by other
  plugins are not covered.
- Nothing can stop someone from photographing the screen with another device.

## Certificate pinning

`pinnedHttpClient` returns a `dart:io` `HttpClient` that checks the server
before it sends any request data. The normal certificate checks still run. There
are two ways to pin, and you choose one for each host:

| Your certificate | Use | What is checked |
|---|---|---|
| You hold the server's private key, including a custom certificate you uploaded to a CDN | `pins` | The server's own key |
| A CDN such as Cloudflare creates and renews it | `authorities` | Who issued the certificate |

```dart
HttpClient createClient() => AppSecurityHandler.pinnedHttpClient(
  pins: {
    'api.example.com': {'<current pin>', '<backup pin>'},
  },
  authorities: {
    'cdn.example.com': cdnRootsPem,
  },
);

// dio
final dio = Dio()
  ..httpClientAdapter = IOHttpClientAdapter(createHttpClient: createClient);

// Retrofit uses the same dio
final api = ApiService(dio);

// package:http
final client = IOClient(createClient());
```

Both are optional. Leave them out, or pass null, to get an ordinary
`HttpClient`. A host in both maps must pass both checks.

A blocked connection throws a `HandshakeException`. It is the subclass
`CertificatePinningException` when the key does not match or the host is not
listed. In dio it is the `error` of the `DioException`.

### `pins`: your own key

Run this from a network you trust, without a proxy:

```bash
echo | openssl s_client -connect api.example.com:443 -servername api.example.com 2>/dev/null | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64
```

For the backup pin, create a second private key, keep it offline, and hash it:

```bash
openssl pkey -in backup_key.pem -pubout -outform der | openssl dgst -sha256 -binary | openssl base64
```

Pins are not secret. Private keys are: never put one in the app.

### `authorities`: Cloudflare or another CDN

The CDN can change the key at any renewal, so a pin on the key would lock out
your users. Accept the root certificates of its authorities instead. Put them in
one PEM file, one after the other, and load it as an asset:

```dart
final cdnRootsPem = await rootBundle.loadString('assets/cdn_roots.pem');
```

Include every current root, both RSA and ECDSA, of every authority the CDN can
use, not only the one your host uses today. Each authority can have several. For
Cloudflare the authorities are:

- [Let's Encrypt](https://letsencrypt.org/certificates/)
- [Google Trust Services](https://pki.goog/)
- SSL.com
- Sectigo, for backup certificates

Check Cloudflare's
[current list](https://developers.cloudflare.com/ssl/reference/certificate-authorities/)
before each release. Cloudflare says not to use that list for pinning, so
`authorities` is a trade-off it does not support: if it moves to an authority
that is not in your app, your users are locked out until they update. The way it
[recommends](https://developers.cloudflare.com/ssl/reference/certificate-pinning/)
is to upload a custom certificate, reuse its key on renewal, and pin that key
with `pins`.

This check is weaker than `pins`: a certificate that a listed authority issues
to someone else for your host would be accepted. It still blocks certificates
added to the device, such as those of Charles or Burp.

### Before you turn it on

- With `pins`, if the key changes and no pin matches, every installed app stops
  connecting until it is updated. Reuse the key when you renew the certificate.
- With either map set, the client blocks plain http, hosts that are not listed,
  and proxies. Users on networks that require a proxy cannot connect.
- It covers only requests made with this client. WebViews, native SDKs and
  `Image.network` are not covered. Flutter web is not supported.
- Someone who controls the device can remove the check from the app.

## Adding a check

Each native check is a class that implements `ThreatDetector` on Android and iOS. Add
the class, then register it in `AppSecurityHandlerPlugin` on both platforms and
expose it in `AppSecurityHandler`.
