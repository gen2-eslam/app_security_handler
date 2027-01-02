# Deep link security

Any app, web page, message or QR code can open a link to your app. `DeepLinkPolicy` checks
that a link has a form that you listed, before your app uses it.

It is **not automatic**. The package does not see the links that Android or iOS delivers. Your
app passes each link to the policy, and a link that it does not pass is not checked.

## Check a link

```dart
final links = DeepLinkPolicy(
  schemes: {'https'},
  hosts: {'example.com'},
  paths: {'/account', '/orders/:id'},
);

final decision = links.checkText(text);
if (decision.isAllowed) router.go(Uri.parse(text).path);
```

What you do not list is rejected. `decision.reasons` has every broken rule, and never the
link itself, so you can log it.

| Rule | What is allowed |
|---|---|
| `schemes` | These schemes, in lower case. Schemes such as `javascript` and `file` cannot be listed |
| `hosts` | These exact hosts. `evilexample.com`, `example.com.` and look-alike letters are rejected |
| `includeSubdomains` | Also every subdomain. Use it only if you control all of them. The package does not know that `co.uk` or `github.io` are shared |
| `ports` | The usual port, and these |
| `paths` | The whole path. `/orders/:id` allows `/orders/7`, but not `/orders` or `/orders/7/edit` |
| `parameters` | These query parameters, each with a rule |
| `allowUnknownParameters` | Other parameters too. Do not read them |
| `allowFragment` | The part after `#` |
| `maxLength` | Up to 2048 characters, if you do not change it |

These are always rejected: a user name or password, `..` and `//` in the path, `\`, spaces and
control characters, wrong or double `%` codes, text that is not UTF-8, and the same parameter
twice.

To hear about rejected links in one place, check through the package. The result is the same, and
`onUnsafeDeepLink` and `onRejectedRequest` get what was rejected, without the link:

```dart
final decision = AppSecurityHandler.instance.validateDeepLinkText(text, policy: links);
```

### Parameters

```dart
DeepLinkPolicy(
  schemes: {'https'},
  hosts: {'example.com'},
  paths: {'/orders'},
  parameters: {
    'page': ValueRule.integer(min: 1, max: 500, required: true),
    'tab': ValueRule.oneOf({'open', 'done'}),
    'code': ValueRule.text(pattern: RegExp('[A-Z0-9]{6}')),
    'next': ValueRule.link(hosts: {'pay.example.com'}),
    'day': ValueRule.custom((value) => DateTime.tryParse(value) != null),
  },
);
```

Use `ValueRule.link` for a parameter that says where to go next. Without it, a link to your
app can send the user to any site (an open redirect). It checks the host and not the path. If
your own `ValueRule.custom` throws, the value is rejected.

### Custom schemes

In `myapp://orders/7`, the host is `orders` and the path is `/7`:

```dart
DeepLinkPolicy(schemes: {'myapp'}, hosts: {'orders'}, paths: {'/:id'});
```

Leave `hosts` out for links without a host, such as `myapp:///orders/7` and `myapp:/orders/7`.
`myapp:orders/7`, without a slash, is always rejected. If web links and custom links have
different forms, make a policy for each.

## `checkText` or `check`

`Uri.parse` repairs a link while it reads it. After that, nobody can see what was there:

| Link | `Uri.parse` makes | `checkText` | `check` |
|---|---|---|---|
| `https://example.com/a/../account` | `/account` | rejected | allowed |
| `https://example.com\account` | `/account` | rejected | allowed |
| `https://@example.com/account` | no user name | rejected | allowed |
| `https://ex%61mple.com/account` | `example.com` | rejected | allowed |
| `https://example.com/account?note=%zz` | `%25zz` | rejected | allowed, if `note` is |
| `https://example.com/orders/a%2Fb` | no change | rejected | rejected |
| `https://example.com.evil.com/account` | no change | rejected | rejected |

An allowed `Uri` is safe to use **as that `Uri`**, because that is what was checked. Do not
check the `Uri` and then give the original text to something else, such as your server.

- Use `checkText` if you can get the text. app_links has `stringLinkStream`.
- Use `check` if you only get a `Uri`, as in go_router.

### With app_links

> The code in this section is not compiled by our tests. It was written against the source of
> app_links 7.2.2 and go_router 18.2.1.

```dart
final router = GoRouter(
  initialLocation: '/',
  // Do not start at a place that came from outside. See below.
  overridePlatformDefaultLocation: true,
  routes: routes,
);

AppLinks().stringLinkStream.listen((text) {
  if (!links.checkText(text).isAllowed) return;
  final uri = Uri.parse(text);
  router.go(Uri(path: uri.path, query: uri.hasQuery ? uri.query : null).toString());
});
```

Flutter also handles links by itself since version 3.27. Turn that off, or the same link
reaches your router unchecked:

```xml
<!-- AndroidManifest.xml, inside the activity -->
<meta-data android:name="flutter_deeplinking_enabled" android:value="false" />
```

```xml
<!-- ios/Runner/Info.plist -->
<key>FlutterDeepLinkingEnabled</key>
<false/>
```

### With only go_router

The top-level `onEnter` runs for links and also when your own app navigates. Your own
`go('/account')` has no scheme, so the policy would reject it:

```dart
onEnter: (context, current, next, router) {
  final uri = next.uri;
  final isLink = uri.hasScheme || uri.hasAuthority;
  return !isLink || links.check(uri).isAllowed
      ? const Allow()
      : const Block.stop();
},
```

This has a gap on Android: a place without a scheme can come from outside too.

### The `route` extra on Android

`FlutterActivity` reads its first route from an intent extra named `route`, also if Flutter's
deep links are off. Your launcher activity is exported, so another app can start it with
`route` set to `/account`. That is not a link, and no policy sees it. Close it in one of these
ways:

- With go_router, set `overridePlatformDefaultLocation: true`, as above.
- Or ignore the extra in `MainActivity` (not compiled by our tests). Links still work:

  ```kotlin
  class MainActivity : FlutterActivity() {
      override fun getInitialRoute(): String? = null
  }
  ```

## A link is only a request

An allowed link has the right form. It says nothing about who sent it, or whether the user
wants it.

- **Never pay, delete, log in, or change an account only because a link asked for it.** Open
  the screen, show what will happen, and let the user confirm it.
- Ask for the login first, and keep the checked link until it is done.
- Your server must check that this user may see order 7. The link only says 7.
- Do not put passwords or long-lived tokens in links. Other apps, logs and browsers can see
  them. A login or reset link needs a code that works once, for a short time, and is checked
  by your server. Use PKCE for OAuth.

## Make the platform send links only to you

The policy checks what arrives. It cannot stop another app from receiving your links.

### Android App Links

```xml
<intent-filter android:autoVerify="true">
    <action android:name="android.intent.action.VIEW" />
    <category android:name="android.intent.category.DEFAULT" />
    <category android:name="android.intent.category.BROWSABLE" />
    <data android:scheme="https" />
    <data android:host="example.com" />
    <data android:pathPrefix="/orders/" />
</intent-filter>
```

Android then reads `https://example.com/.well-known/assetlinks.json`. Serve it as
`application/json`, without a redirect:

```json
[{
  "relation": ["delegate_permission/common.handle_all_urls"],
  "target": {
    "namespace": "android_app",
    "package_name": "com.example.app",
    "sha256_cert_fingerprints": ["<SHA-256 of the signing certificate>"]
  }
}]
```

With Play App Signing, use the fingerprint of the app signing key in the Play Console, and not
of your upload key. On Android 11 and older, every host in the manifest must pass, or none
counts.

An intent filter is not a check. Another app can start your activity by its name with any
address, so keep the policy even if the links are verified.

### iOS Universal Links

Add the *Associated Domains* capability with `applinks:example.com`, and serve
`https://example.com/.well-known/apple-app-site-association`, without an extension or a
redirect:

```json
{
  "applinks": {
    "details": [{
      "appIDs": ["TEAMID.com.example.app"],
      "components": [{ "/": "/orders/*" }, { "/": "/account" }]
    }]
  }
}
```

Apple's servers keep a copy, so a change takes time to arrive. For a test, use
`applinks:example.com?mode=developer` and remove it before the release.

### Custom schemes

Nobody owns `myapp://`. Another app can claim it too, and may then get your link with
everything in it. Use https links for anything that matters, and never send a secret with a
custom scheme.

### Scenes on iOS

Flutter 3.41 and later use the scene life cycle of iOS. iOS then calls
`scene(_:openURLContexts:)`, `scene(_:continue:)` and `scene(_:willConnectTo:options:)`, and no
longer the link methods of the app delegate. Old link code in `AppDelegate.swift` is then silently
not called. Move it to your `FlutterSceneDelegate`, call `super`, and check that your link
plugin supports scenes. A link that starts the app arrives in `willConnectTo`, so test it
with the app closed and with the app open.

## Test it

Most of it needs no device:

```dart
test('links', () {
  expect(links.checkText('https://example.com/orders/7').isAllowed, isTrue);
  expect(links.checkText('https://example.com.evil.com/orders/7').reasons, {
    RejectionReason.host,
  });
});
```

Then test your own wiring, with an allowed and a rejected link, and with the app open and
closed:

```bash
# Android: with the package name, the intent filter's own rules do not help you.
adb shell am start -W -a android.intent.action.VIEW -d "https://example.com/orders/7" com.example.app
adb shell am start -W -a android.intent.action.VIEW -d "https://example.com/orders/7/edit" com.example.app

# Android: the route extra. Your app must open its normal first screen.
adb shell am start -W -n com.example.app/.MainActivity --es route /account

# Android: are the links verified?
adb shell pm verify-app-links --re-verify com.example.app
adb shell pm get-app-links com.example.app

# iOS Simulator. An https link opens Safari if the association does not work.
xcrun simctl openurl booted "myapp://orders/7"
xcrun simctl openurl booted "https://example.com/orders/7"
```

For a link with `&`, put single quotes inside the double quotes: `-d "'https://…?a=1&b=2'"`.

## Good links that are rejected

- A final slash: `/account/` is not `/account`. List both if you use both.
- Campaign parameters such as `utm_source`. List them, or set `allowUnknownParameters`.
- A space, `@`, `:` or an encoded ASCII character in a path. Put such a value in a parameter.
- Letters that are not ASCII and not encoded, such as `/orders/é`. `checkText` rejects them.
  `check` allows the encoded form in a `:name` part, because `Uri.parse` has encoded it.
- `HTTPS://` in capital letters, with `checkText`.
- Links of an older version of your app.

So a rejection is no proof of an attack. Open your start screen, and do not show the link.

## Platforms and unknown results

The policy is only Dart, and gives the same answer on every platform. It asks nothing of the
device, so there is no unknown result: a link that it cannot read is rejected as `malformed`.

It does **not** protect against a changed app, a link that another app received, a screen that
acts without a confirmation, or a server that does not check who is asking.

## Sources

- [Verify App Links](https://developer.android.com/training/app-links/verify-applinks)
- [Flutter deep linking](https://docs.flutter.dev/ui/navigation/deep-linking)
- [Flutter and UIScene](https://docs.flutter.dev/release/breaking-changes/uiscenedelegate)
- [Associated domains](https://developer.apple.com/documentation/xcode/supporting-associated-domains)
