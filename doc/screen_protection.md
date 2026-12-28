# Screen protection

How to hide what is on the screen from screenshots, recordings, other apps, other keyboards
and the app switcher. Everything here is off until you turn it on.

**Start with `SensitivePage`.** It turns the right protections on for one page and off again.
Use the single methods only when you need something for the whole app.

## Sensitive pages

`SensitivePage` protects the screen while a page is open:

```dart
SensitivePage(
  // Optional. By default ScreenProtection.standard.
  protections: {...ScreenProtection.standard}..remove(ScreenProtection.screenControl),
  child: const PaymentPage(),
)
```

| `ScreenProtection` | Android | iOS | By default |
|---|---|---|---|
| `screenshots` | Yes, recordings too | | Yes |
| `iosScreenshots` | | Yes, not documented by Apple, see [screenshots](#screenshots) | |
| `screenRecording` | Covered by `screenshots` | Black cover | Yes |
| `overlays` | Android 12+ | | Yes |
| `obscuredTouches` | Yes | | Yes |
| `screenControl` | Yes, before Android 14 also for TalkBack | | Yes |
| `thirdPartyKeyboards` | | Yes | Yes |
| `nativeWindows` | Android 10+ | | Yes |
| `appSwitcher` | Android 13+ | Yes | |

Sensitive pages can open each other: a protection stays on until the last page that wants it
closes. The methods below, such as `setScreenshotBlocking`, do the same for the whole app
until you turn them off, and a page never turns off what you turned on with them.

It protects the whole app as long as the widget is in the tree, so also while another page is
on top, or for a tab that is kept alive but not shown.

## Results of the methods

Every `set...` method returns a `Future<bool>`: whether it worked. The exact
meaning is in the documentation of each method. `false` after you asked to turn one on means
that the platform or its version does not have it, or that the app runs in
[`SecurityMode.testing`](getting_started.md#builds-for-testers). Do not show the page as
protected without looking at the result.

| Method | Read it back with |
|---|---|
| `setScreenshotBlocking` | `isScreenshotBlocked()` |
| `setOverlayBlocking` | `isOverlayBlocked()` |
| `setScreenControlBlocking` | `isScreenControlBlocked()` |

## Screenshots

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
| Android 11 to 13 | `unsupported` | Yes |
| iOS | Yes | Only with `iosSecureField: true` |

`iosSecureField` draws the app inside a secure text field, which iOS leaves out
of screenshots and recordings. The user still sees the app. Apple does not
document this use, so an iOS update can stop it without an error, and App Review
could object. Test it on a real device with each new iOS version. If you only
want public APIs, leave it out and use `setScreenRecordingCover`.

## Screen recording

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
| Android 11 to 14 | `unsupported` | Yes, with `setScreenshotBlocking` |
| iOS | Yes | Yes, with `setScreenRecordingCover`, or `setScreenshotBlocking` with `iosSecureField` |

## App switcher

```dart
final hidden = await security.setAppSwitcherCover(enabled: true);
```

On iOS a black window covers the app while it is not active, which includes the moment
behind a system dialog or Face ID. Android needs version 13. On older versions the result
is false, and `setScreenshotBlocking` hides the picture too.

## Keyboards

A keyboard can read everything that the user types.

```dart
// iOS: only the keyboard of the system works in your app.
await security.setThirdPartyKeyboardBlocking(enabled: true);

// Android: reports a keyboard that is not from the system or a store you trust.
final keyboard = await security.checkThreat(SecurityThreat.untrustedKeyboard);
```

Blocking closes a keyboard that is open. Android does not let an app choose the keyboard, so there it is only reported. Some people
need another keyboard, for their language or because of a disability: block it only on
sensitive screens. For passwords, use `obscureText: true`, and for other private texts
`enableIMEPersonalizedLearning: false`, which asks Android keyboards not to learn from them.

## Calls and screen control (Android)

```dart
// Fraudsters often keep the victim on the phone during a payment.
security.onOngoingCall.listen((state) {
  if (state != CallState.stopped) {
    // Warn the user.
  }
});

// On a sensitive screen.
await security.setOverlayBlocking(enabled: true);       // Android 12+
await security.setScreenControlBlocking(enabled: true); // Accessibility services
await security.setObscuredTouchBlocking(enabled: true); // Every version

// Extend the blocks above, and screenshot blocking, to native dialogs. Android 10+
await security.setNativeWindowProtection(enabled: true);
```

`setScreenControlBlocking` also hides the app from TalkBack before Android 14, so
turn it off when the user leaves the screen. There it also keeps back the events in which Flutter
tells the services what the user types.

`setObscuredTouchBlocking` ignores a touch that passes through a window of another app. A
screen filter app can then make your app stop answering, so use it only on sensitive
screens. It does not hide the app from accessibility services.

## Copy a secret

```dart
await security.copySensitive(password, clearAfter: const Duration(seconds: 30));
```

Android 13 and later hide the text in the preview, and iOS keeps it off the user's other
devices. It is removed after `clearAfter`, unless something else was copied.
