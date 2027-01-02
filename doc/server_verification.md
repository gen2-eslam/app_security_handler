# Server verification

Optional. Without it, the package only checks on the device. With it, your server
judges the app and the device with Google's Play Integrity and Apple's App Attest,
which are much harder to fake than a check inside the app.

| Your server says | It decides | Android | iOS |
|---|---|---|---|
| `isAppGenuine` | `appIntegrity` | Yes | Yes |
| `isFromStore` | `unofficialStore` | Yes | Leave it out |
| `isDeviceGenuine` | `root`, `bootloader` and `emulator` | Yes | Leave it out |
| `isBootGenuine` | `bootloader` alone, from the [key attestation](#key-attestation) | Optional | Leave it out |

- `true` is `notDetected`, `false` is `detected`, and the local check does not run.
- A missing field leaves that threat to the local check. If your server should have judged it, the
  result has `ThreatSource.fallback` and `FallbackReason.notJudged`, and is not a clear answer for a
  [`SecurityGate`](getting_started.md#wait-for-the-first-checks) or `RiskPolicy.required`. By default
  that is so for all five threats on Android, and for `appIntegrity` on iOS.
- If your server never judges one of them, leave it out of `decides`. Its local result is then a
  normal one: `decides: {SecurityThreat.appIntegrity, SecurityThreat.root}`. On iOS the package
  always looks for a jailbreak itself.
- On Android 12 and older, `bootloader` is also checked locally when the device is
  genuine, because Google does not need proof from the hardware there.
- If `isBootGenuine` and `isDeviceGenuine` are both `false`, the local checks decide `root` and
  `emulator`: Google refuses every system that the maker did not sign, rooted or not.
- If there is no verdict at all, for example without a network, the local checks run
  and `status.source` is `ThreatSource.fallback`. An answer with none of the four fields is the
  same, but does not call `onFailure`, because your server did answer.
- A `false` stays until your server says something else **about the same field**, also without a
  network. An answer that leaves the field out does not take it back. It is only kept in memory, so
  it ends when the app is closed, or when `configure` gets another `ServerVerification` object.
- `status.fallbackReason` says why the device answered: `unreachable`, `noVerdict` or `notJudged`.

**Someone can block the network to cause the fallback, and a changed app can ignore
any verdict.** So do not only show the result in the app: let the server refuse
sensitive requests, such as payments, from a session without a recent good verdict.

## In the app

```dart
security.configure(SecurityConfig(
  serverVerification: ServerVerification(
    androidCloudProjectNumber: 123456789012, // Leave out to skip Android
    androidKeyAttestation: true, // Optional, see "Key attestation"
    iosAppAttest: true, // Leave out to skip iOS
    challenge: () => api.integrityChallenge(),
    verify: (proof) async =>
        ServerVerdict.fromJson(await api.verifyIntegrity(proof.toJson())),
    onFailure: (error) => log('Local checks took over: $error'),
  ),
));
```

`verify` must throw if the server did not answer, and return `false` for a bad proof.
Watch `onFailure`: a wrong project number, for example, only shows up there. For Play Integrity it
gets a `PlatformException` with Google's `errorCode` in its `details`, see
[troubleshooting](troubleshooting.md#play-integrity-gives-no-proof).

`checkThreat` asks the server each time, except that checks which run at the same moment share one
request. `checkAllThreats` and `onThreat` use a verdict again for `reuseFor`, 10 minutes by default.
The repeats while the app is open use the last verdict, or check on the device. They only ask the
server again when a good verdict is older than an hour, or than `reuseFor` if that is longer. Google
allows 10,000 requests a day unless you ask for more, and one user can need several.

The first request after an install can be slow. If it passes `timeout`, 15 seconds by
default, that check falls back, and the next one uses the verdict that came late.
`onThreat` checks again when the app returns from the background.

## Setup

**Android:** in the Play Console, open the app's Play Integrity page and link a
Google Cloud project that has the Play Integrity API. Use its project *number*. Your
server needs a service account of that project. Only an app that Google Play
distributes gets good verdicts, for example through an internal test. Debug builds
are `detected`.

**iOS:** add the App Attest capability in Xcode. Builds from Xcode use Apple's
development environment, and builds from TestFlight and the App Store the production
one. The Simulator does not have App Attest.

## The challenge

Return a new random text of at least 16 characters, such as 32 random bytes as
base64url. Save it for a few minutes and accept it only once. The proof contains its
SHA-256 hash: as base64 in `requestHash` on Android, and as `clientDataHash` on iOS.

## Checking the proof

The app sends this, where `type` is `playIntegrity`, `appAttestKey` or
`appAttestAssertion`, and `keyId` is only there on iOS. `keyAttestation` is only there on
Android, if you turned it on and the device gave one:

```json
{ "type": "playIntegrity", "challenge": "...", "token": "...", "keyId": "...",
  "keyAttestation": ["..."] }
```

First check that the challenge is yours, belongs to this user's session and was not used before. Mark
it as used in one step with the check, so that two requests at the same moment cannot both pass.

### Play Integrity

Send the token to Google with the scope
`https://www.googleapis.com/auth/playintegrity`:

```
POST https://playintegrity.googleapis.com/v1/PACKAGE_NAME:decodeIntegrityToken
{ "integrity_token": "TOKEN" }
```

Do this only once for each token. Google empties the verdicts when it sees a token
again, which would make a genuine device look bad.

Then read `tokenPayloadExternal` from the answer. In Node.js:

```js
const { createHash } = require('node:crypto');

function playIntegrityVerdict(payload, { packageName, challenge, now = Date.now() }) {
  const request = payload.requestDetails ?? {};
  const age = now - Number(request.timestampMillis);
  const isOurs =
    request.requestPackageName === packageName &&
    request.requestHash === createHash('sha256').update(challenge).digest('base64') &&
    age > -60_000 && age < 5 * 60_000; // For a payment, accept less
  if (!isOurs) return { isAppGenuine: false, isDeviceGenuine: false, isFromStore: false };

  const app = payload.appIntegrity?.appRecognitionVerdict;
  const license = payload.accountDetails?.appLicensingVerdict;
  // Google leaves the list out when the device fails, so missing means false.
  const device = payload.deviceIntegrity?.deviceRecognitionVerdict ?? [];
  // Google Play Games on PC. Undefined, so the local checks decide.
  const isOnlyVirtual =
    device.includes('MEETS_VIRTUAL_INTEGRITY') && !device.includes('MEETS_DEVICE_INTEGRITY');
  return {
    isAppGenuine: { PLAY_RECOGNIZED: true, UNRECOGNIZED_VERSION: false }[app],
    isFromStore: { LICENSED: true, UNLICENSED: false }[license],
    isDeviceGenuine: isOnlyVirtual ? undefined : device.includes('MEETS_DEVICE_INTEGRITY'),
  };
}
```

Google only gives `MEETS_VIRTUAL_INTEGRITY` if you release your app for Google Play Games on PC. It
means an emulator that Google trusts. With `false`, its honest players would be reported as `root`
and `bootloader` too. The local check still reports `emulator` there, see [limits](limits.md).

#### Apps that can see or control the screen

Google can also say whether other apps that run now can record the screen, control the device or
draw over your app, as fraudsters do with remote control apps. Turn on *app access risk* for your
app in the Play Console, and read it from the same payload:

```js
const apps = payload.environmentDetails?.appAccessRiskVerdict?.appsDetected;
const isWatched = ['UNKNOWN_CAPTURING', 'UNKNOWN_CONTROLLING'].some((risk) => apps?.includes(risk));
```

- `UNKNOWN_` apps did not come from Google Play or with the device. A work profile can make an
  honest app `UNKNOWN_` too. `KNOWN_` apps can be misused as well, but many honest users have them.
- Google leaves out accessibility services that it has verified, so blind users can go on.
- If `apps` is missing, Google did not check. That does not mean that all is well.

This is not a part of the `ServerVerdict`: use it on your server, for example to refuse a payment
until the user closes the other app. Ask for a new proof right before a payment, as in
[One action](#one-action), because an app can start after the last one. If `apps` is missing,
`isWatched` is false although nobody looked: treat a missing list as unknown.

The same payload can have `playProtectVerdict`, if you turn it on: `NO_ISSUES`, `NO_DATA`,
`POSSIBLE_RISK`, `MEDIUM_RISK`, `HIGH_RISK` or `UNEVALUATED`. Honest users have Play Protect off
too, so warn them, and do not refuse for `NO_DATA`, `POSSIBLE_RISK` or `UNEVALUATED`. See
[Google's description](https://developer.android.com/google/play/integrity/verdicts).

If you also publish outside Google Play, leave out `isFromStore`, and `isAppGenuine`
too if another store signs the app with its own key. The local checks then use
`androidStores` and `androidCertificateHashes`. Devices without Google Play, such as
new Huawei phones, always use the local checks.

### Key attestation

Optional, on Android. With `androidKeyAttestation: true`, the proof also has the statement of
the device's secure hardware: a list of certificates as base64, the one of the key first. The
package checks such a statement on the device for `bootloader`, but there a hook can change the
result. On your server it cannot. It also says more than Play Integrity: the state of the
bootloader on every Android version, and the date of the security update.

Use a maintained library, such as Google's
[keyattestation](https://github.com/android/keyattestation) for Kotlin, and check that:

The library does most of this. If you write it yourself, note that only the first certificate may
have the attestation: a second one further up the list means that someone added it.

1. The attestation came from the `TrustedEnvironment` or `StrongBox`, and not from `Software`.
2. The certificates lead to one of
   [Google's roots](https://android.googleapis.com/attestation/root).
3. The challenge in it is the SHA-256 hash of your challenge, as 32 bytes.
4. `attestationApplicationId` has your package name and the SHA-256 hash of your signing
   certificate.
5. `deviceLocked` is true and `verifiedBootState` is `Verified`.
6. No certificate is on
   [the list of revoked keys](https://android.googleapis.com/attestation/status).
7. `osPatchLevel` is not older than you accept.
8. No certificate is out of date. There is one exception: the certificates that were put in at the
   factory can be, and Google says to accept them. Compare the public key of the root with Google's
   list, because the same root was published with several dates.

What a failure means. Start with 1: a statement from `Software` normally leads to another
root, so if 1 fails, do not judge the rest.

- **2 to 4, while 1 is fine:** return `isDeviceGenuine: false`.
- **5:** return `isBootGenuine: false`, and `true` if 1 to 6 are fine. Honest devices with another
  system, such as GrapheneOS, fail too. They are then reported as `bootloader` only, and not as
  `root` and `emulator`.
- **1, or `keyAttestation` is missing:** a tool may have blocked it, but some honest devices
  have no attestation from hardware either. Do not return `false` for this alone: leave out
  `isBootGenuine`, and let Play Integrity decide `isDeviceGenuine`.
- **8 alone:** leave out `isBootGenuine`, and let Play Integrity decide `isDeviceGenuine`.
- **6 and 7:** an honest device can have a revoked key, because makers share keys between
  devices, or an old system.

For the last three groups, decide by the risk: for example, allow reading and refuse payments.

**This raises the cost, and is not proof.** An attacker can pass your challenge on to a clean
phone that runs your app and send you its real answer
([how](https://blog.quarkslab.com/bypassing-android-hardware-attestation.html)). So accept each
challenge once and only for a short time, combine it with Play Integrity, and look for one
device that answers for many accounts.

### App Attest

Use a maintained library, or follow
[Apple's steps](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server).

- **`appAttestKey`:** `token` is the attestation as base64. Verify it up to Apple's
  App Attest root, with your team ID and bundle ID, and check that the key matches
  `keyId`. Save the public key and the counter for this installation. Several people can use one
  device, and one person several devices, so do not keep only one key for each user.
  If the key is good, but you leave `isAppGenuine` out, return `"isAppAttestKeySaved": true`.
  Without either, the app makes another key next time.
- **`appAttestAssertion`:** `token` is the assertion as base64. The signed client data
  is the challenge. Verify it with the saved key, and check that the counter grew. Save the new
  counter in one step with that check.

The attestation also says how the app was distributed. Read `apple_validation_category_01` from the
extensions of the authenticator data:

| Value | The app is from | Accept it |
|---|---|---|
| 4 | The App Store | Yes |
| 2 | TestFlight | If you test with it |
| 3 | Xcode | Only on your test server |
| 5 | An enterprise or ad hoc profile | Only if you distribute like that |
| Others | | No |

This finds a copy of your app that someone signed again. If the value is missing, do not refuse the
app for that alone.

Return `{ "isAppGenuine": true }` if all is well, and `false` if not. If you do not
have the key, return `{}`: the local check decides this time, and the app registers a
new key on the next check.

If you have the key but cannot judge the app now, for example because your database failed, return
`{ "isAppAttestKeySaved": true }`, or throw in `verify`. The app then keeps its key. Apple counts the
keys of each device, and an honest one with many looks suspicious.

App Attest says that this is your app on a real Apple device. **It does not say that the iPhone has
no jailbreak.**

## One action

A verdict tells you about the app and the device, some minutes ago. For one sensitive action, such
as a payment, `proveRequest` gets a new proof that is bound to exactly that request:

```dart
final request = jsonEncode({'to': account, 'amount': '250.00', 'currency': 'EUR'});
final challenge = await api.actionChallenge();
final proof = await security.proveRequest(request, challenge: challenge);
await api.pay(request: request, proof: proof.toJson());
```

It needs `serverVerification` and throws if there is no proof. No local check takes its place, so
decide what happens then: refuse, or ask the user for another proof of who they are.

On your server:

1. Take `request` as the text that arrived. Do not parse it and write it again: a space or another
   order gives another hash.
2. The challenge must be yours, from this session, made for an action, and not used before. Keep the
   ones for actions apart from the ones for verdicts.
3. The signed text is the challenge, a dot, and the SHA-256 hash of `request` as base64url **with**
   the `=` at the end. Its own SHA-256 is in `requestHash` or `clientDataHash`.
4. Check the rest of the proof as above. There is no `keyAttestation` in it.
5. Do what `request` says, and nothing that came outside of it.
6. Do it once. Save the challenge with the action, so that a repeat after a lost answer gives the
   same result and not a second payment.

```js
const signedText = (challenge, request) =>
  `${challenge}.${createHash('sha256').update(request).digest('base64url')}=`;

// Play Integrity: instead of the challenge
playIntegrityVerdict(payload, { packageName, challenge: signedText(challenge, request) });
```

- It proves that your app sent this request, not that the user wanted it. For a payment, show the
  amount and the receiver, and ask for the fingerprint or the password too.
- On iOS, the app first registers a key if your server has none. That takes one more challenge and
  one call of `verify`.
- Ask one at a time. App Attest counts each signature, so your server refuses the older of two that
  arrive in the wrong order.
- Each proof counts against Google's daily quota.
