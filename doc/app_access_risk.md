# Apps that can see or control the screen

Optional, Android only. Google's Play Integrity can say whether other apps that run now could record
the screen, control the device or draw over your app, as fraudsters do with remote control apps. It
can also say what Play Protect found. Your server reads both from the token that it already gets for
[server verification](server_verification.md), and passes them on to the app.

**These are things that apps could do, and no proof of an attack.** So they are not a
`SecurityThreat`: they change no check, no `RiskPolicy` and no `SecurityGate`.

## What Google reports

The names are from [Google's description](https://developer.android.com/google/play/integrity/verdicts),
read in January 2027.

| In `environmentDetails.appAccessRiskVerdict.appsDetected` | `AppCapability` | What it means |
|---|---|---|
| `KNOWN_INSTALLED`, `UNKNOWN_INSTALLED` | `installed` | Such apps are installed. Normal on almost every device |
| `KNOWN_CAPTURING`, `UNKNOWN_CAPTURING` | `capturing` | An app runs that could see the screen |
| `KNOWN_CONTROLLING`, `UNKNOWN_CONTROLLING` | `controlling` | An app runs that could control the device, and read what goes in and out of your app |
| `KNOWN_OVERLAYS`, `UNKNOWN_OVERLAYS` | `overlays` | An app runs that could draw over your app |

`KNOWN_` apps came from Google Play or with the system (`isKnownToPlay` is true). `UNKNOWN_` are all
others. An app that is only in another profile of the device, such as a work profile, is always
`UNKNOWN_`, also if it came from Google Play.

| `environmentDetails.playProtectVerdict` | `PlayProtectState` | What it means |
|---|---|---|
| `NO_ISSUES` | `noIssues` | It is on and found nothing |
| `NO_DATA` | `noData` | It is on, but has not scanned yet |
| `POSSIBLE_RISK` | `possibleRisk` | It is off |
| `MEDIUM_RISK` | `mediumRisk` | It found apps that could do harm |
| `HIGH_RISK` | `highRisk` | It found dangerous apps |
| `UNEVALUATED` | `unevaluated` | Google did not check, for example because it does not trust the device |

A value that Google adds later becomes `other`, and not an error.

## What it does not say

- Which app it is, or whether that app really looks at yours.
- Anything about verified accessibility services. Google leaves those out on purpose.
- What happens after the proof. An app can start one second later.
- Anything on iOS. Apple has nothing like it, so the state there is always `notReported` or
  `noAnswer`. [Screen protection](screen_protection.md) can see a recording there.
- The truth, if someone controls your app. They can change what the app gets from your server. Only
  your server can refuse for sure.

## Setup

1. Set up Play Integrity as in [server verification](server_verification.md#setup). The Google Cloud
   project has to be linked in the Play Console.
2. In the Play Console, open your app and go to *Protected with Play*. Next to *Play Integrity API*,
   click *Manage*, and then *Change responses*. Turn on app access risk, the Play Protect verdict, or
   both, and save.

**The change counts at once, also for the app that your users have.** Let your server accept the new
fields first.

- It costs no extra request: the signals are in the same token. The daily quota is 10,000 requests
  unless you ask for more.
- Google says that app access risk makes the requests slower. Look at your `timeout`.
- It needs version 1.4.0 of Google's library (this package has 1.7.0), Android 6, a recent Play Store,
  and a phone, tablet or foldable. Google must know the installed version of your app, so a debug
  build normally gets an empty verdict.
- If you tell Google Play what data your app collects, think of these signals too.

## On your server

Decode the token only on your server, and never in the app. Add this to the example in
[server verification](server_verification.md#play-integrity), and send Google's values on as they are:

```js
function otherApps(payload) {
  const environment = payload.environmentDetails;
  return {
    accessRisk: environment?.appAccessRiskVerdict, // Keep an empty {}: Google did not look
    playProtect: environment?.playProtectVerdict,
  };
}

const verdict = playIntegrityVerdict(payload, { packageName, challenge });
// A token that is not for this request says nothing about this device.
const isOurs = verdict.isAppGenuine !== false;
return isOurs ? { ...verdict, ...otherApps(payload) } : verdict;
```

`isAppGenuine` is also `false` for a changed app. Its signals are not worth anything either.

The answer to the app then looks like this. `ServerVerdict.fromJson` reads it:

```json
{ "isAppGenuine": true, "isDeviceGenuine": true, "isFromStore": true,
  "accessRisk": { "appsDetected": ["KNOWN_INSTALLED", "UNKNOWN_CONTROLLING"] },
  "playProtect": "NO_ISSUES" }
```

Leave a field out if Google did not send it. Do not replace it with an empty list or `NO_ISSUES`. A
wrong type, such as a text for `accessRisk`, counts as unknown and does not hide the rest of the verdict.

Google has more optional fields, such as `recentDeviceActivity` and `deviceRecall`. They are about
abuse of your service, so use them on your server. The package does not pass them on.

## What the app gets

An `AccessRiskReport` has the newest signals. `stateOf` keeps the cases apart:

| `SignalState` | What happened | Is it clean? |
|---|---|---|
| `found` | Google named it | No |
| `notFound` | Google looked and did not name it | Yes, at `checkedAt` |
| `notEvaluated` | Google's verdict was empty | Unknown |
| `notReported` | Your server did not send it. Often it is not turned on in the Play Console | Unknown |
| `noAnswer` | No verdict has come from your server | Unknown |

- `playProtect` is null if your server did not send it, or if there was no answer.
- `checkedAt` is when the app asked Google. Look at it, because a verdict is used again for
  `reuseFor`, and while the app is open only replaced after an hour or more.
- `isCurrent` becomes false when a later request fails. The old signals stay, with their old time. A
  blocked network so never makes them look clean.
- A newer verdict always replaces them, also if it is empty. Then the state is unknown, and not clean.
- The signals come with the verdicts that the checks ask for. Nothing asks the server only because you
  listen.
- For a sensitive action, ask again right before it. That costs one request. If a request is running
  at that moment, its answer is used.

## Use it in the app

```dart
final report = await AppSecurityHandler.instance.checkAccessRisk();
final control = report.stateOf(AppCapability.controlling);
if (!report.isCurrent) {
  // No fresh answer. Not clean, and no proof of an attack.
} else if (control == SignalState.found) {
  // Ask the user to close the other app, then check again.
}
```

Or set `onDeviceControlRisk`, `onScreenCaptureRisk`, `onOverlayRisk` or `onPlayProtectRisk` in
[`SecurityCallbacks`](callbacks.md#callbacks-that-are-no-threats). They are called only after something
asked your server, such as `appIntegrity`.

## What to do

| | App start | Login | Payment |
|---|---|---|---|
| Only `installed` | Nothing | Nothing | Nothing |
| `controlling`, `UNKNOWN_` | Nothing | Warn, ask for a second factor | Ask the user to close the app, then check again. Else hold the payment |
| `controlling`, `KNOWN_` | Nothing | Nothing | Warn about callers who ask for remote access, ask to confirm |
| `capturing`, `UNKNOWN_` | Nothing | Warn | Warn, hide secrets, ask for a second factor |
| `capturing`, `KNOWN_` | Nothing | Nothing | Hide secrets such as codes and card numbers |
| `overlays` | Nothing | Nothing | Ask to confirm the amount and the receiver again |
| Play Protect `mediumRisk` | Nothing | Warn | Warn, ask for a second factor |
| Play Protect `highRisk` | Warn | Warn, ask for a second factor | Hold it until the user has removed the app |
| Play Protect `possibleRisk`, `noData` | Nothing | Nothing | Ask to turn it on and scan. Do not refuse |
| Unknown: `notEvaluated`, `notReported`, `noAnswer`, `unevaluated`, `other` | Nothing | Go by the rest of the verdict | Go by the rest of the verdict, and ask for a second factor or set a lower limit |

These are suggestions. Count first how often each value comes from your honest users, and decide then.

**For a payment, let your server decide.** Use [`proveRequest`](server_verification.md#one-action): the
server reads the signals from the proof of exactly that payment. The app only needs them to explain
to the user what to do.

Google has its own dialogs that ask the user to close such apps. This package does not show them.

## Do not block automatically

Many honest people have such apps:

- **TalkBack and other help for disabled people.** Google leaves out the services that it has verified,
  but not every helpful app is verified. If you block `controlling`, you can lock out a person who
  cannot use the phone in another way.
- **Screen sharing**, in a meeting or to show something to the family.
- **Remote support** by a company's own help desk, and apps that manage work phones.
- **Overlays:** chat bubbles, blue light filters and password managers.

Say what you saw and what the user can do. Offer another way, such as a call to your support. Never
say that the user has been hacked.

Unknown is not clean, and it is not an attack either. Old phones, tablets with an old Play Store and
phones without Google Play are often unknown.

## Not tested with Google

This was built from Google's documentation and tested with made-up answers. There was no Play Console
project, so no real token with these fields has been read. Test it with an app from an internal test
before you rely on it: once with a screen recorder that runs, and once without.
