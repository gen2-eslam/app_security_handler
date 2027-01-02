# Web view security

A web view runs code from the internet inside your app. `WebViewPolicy` decides which pages it
may open, and which messages those pages may send to your app.

It is **not automatic**. It is not connected to a web view and changes no setting. Your app calls
it from the callbacks of its web view package. It is one of five parts, and you need all of them:

| Part | Who does it |
|---|---|
| [1. Navigation](#1-navigation) | `checkNavigation`, which you call |
| [2. Settings of the web view](#2-settings-of-the-web-view) | You |
| [3. Messages from JavaScript](#3-messages-from-javascript) | `checkMessage`, which you call |
| [4. Network](#4-network) | You, with the settings of Android and iOS |
| [5. Permission for the action](#5-permission-for-the-action) | Your server and the user |

> The code for webview_flutter and flutter_inappwebview on this page is not compiled by our tests.
> It was written against the source of webview_flutter 4.14.1 (Android 4.14.1, iOS 3.27.2) and
> flutter_inappwebview 6.1.5. Neither is a dependency of this package.

```dart
final shop = WebViewPolicy(
  hosts: {'shop.example.com'},
  messages: {
    'openProduct': {
      'id': ValueRule.integer(required: true),
      'tab': ValueRule.oneOf({'info', 'price'}),
    },
    'close': {},
  },
);
```

`checkNavigationText` and `checkMessage` below are methods of the policy. `validateWebViewNavigationText` and
`validateWebViewMessage` of `AppSecurityHandler` give the same answer, and also tell
`onUnsafeWebViewNavigation`, `onUnsafeWebViewMessage` and `onRejectedRequest` what was rejected.

## 1. Navigation

`checkNavigation(Uri)` and `checkNavigationText(String)` allow https on the exact `hosts` and the
usual port. They reject `javascript:`, `data:`, `file:`, `content:`, `blob:`, `about:`, `intent:`,
every other scheme, user names and other ports. They do not check the path or query, which belong
to your server.

| Option | Adds |
|---|---|
| `ports` | These ports |
| `allowAboutBlank` | Exactly `about:blank` |
| `allowHttp` | http. Use it only for a server on your own computer |

Use the text if your package gives it. `Uri.parse` repairs an address, and the web view may read
the original in another way.

```dart
// webview_flutter
final controller = WebViewController()
  ..setJavaScriptMode(JavaScriptMode.unrestricted)
  ..setNavigationDelegate(
    NavigationDelegate(
      onNavigationRequest: (request) =>
          shop.checkNavigationText(request.url).isAllowed
          ? NavigationDecision.navigate
          : NavigationDecision.prevent,
    ),
  );
```

```dart
// flutter_inappwebview
InAppWebView(
  initialSettings: InAppWebViewSettings(useShouldOverrideUrlLoading: true),
  shouldOverrideUrlLoading: (controller, action) async {
    final url = action.request.url;
    return url != null && shop.checkNavigationText(url.rawValue).isAllowed
        ? NavigationActionPolicy.ALLOW
        : NavigationActionPolicy.CANCEL;
  },
);
```

**The callback does not see everything.** A web view does not ask about:

- images, scripts, styles, `fetch`, WebSockets and other requests of a page, on both platforms
- a page that your app loads itself, on Android. Check an address that came from outside, such as
  from a deep link, before you call `loadRequest` or `loadUrl`
- a form that is sent with POST, on Android
- pages inside another page (iframes), on Android: webview_flutter does not call you, and
  flutter_inappwebview calls you but cannot stop them unless you set
  `regexToCancelSubFramesLoading`

So a page that you allow can still load things from, and send things to, any other site. Limit
that on your server with a `Content-Security-Policy` header.

## 2. Settings of the web view

The policy does not see or change these.

| Setting | Use | Default |
|---|---|---|
| JavaScript | Off, if the page works without it | Off in Android. On in flutter_inappwebview |
| File access | Off | In Android, off if you target 30 or later. **On in flutter_inappwebview** (`allowFileAccess`). webview_flutter turns it on when you call `loadFile` |
| Content access | Off | On in Android, except for apps that target a version after `CINNAMON_BUN`. On in flutter_inappwebview (`allowContentAccess`) |
| Access from file pages to other files or sites | Off | Off in flutter_inappwebview |
| Mixed content | Never | Never, if you target Android 5 or later |
| Debugging | Off in a release | Off in flutter_inappwebview on iOS (`isInspectable`) |
| Certificate errors | Cancel, always | Cancel in Android |

```dart
// webview_flutter
final platform = controller.platform;
if (platform is AndroidWebViewController) {
  platform
    ..setAllowFileAccess(false)
    ..setAllowContentAccess(false)
    ..setMixedContentMode(MixedContentMode.neverAllow);
  AndroidWebViewController.enableDebugging(kDebugMode);
} else if (platform is WebKitWebViewController) {
  platform.setInspectable(kDebugMode);
}
```

```dart
// flutter_inappwebview
InAppWebViewSettings(
  useShouldOverrideUrlLoading: true,
  allowFileAccess: false,
  allowContentAccess: false,
  mixedContentMode: MixedContentMode.MIXED_CONTENT_NEVER_ALLOW,
  isInspectable: kDebugMode,
);
```

If you use a callback for certificate errors, never continue after an error, and do not ask the
user. In webview_flutter, do not call `proceed()` in `onSslAuthError`.

## 3. Messages from JavaScript

A bridge lets a page call your app. Any script in the page can use it, also one from an
advertisement or from another page inside it. So two things must be checked: who sent the message,
and what it says.

```dart
final decision = shop.checkMessage(
  text,
  origin: originFromTheWebView,
  isMainFrame: isMainFrameFromTheWebView,
);
```

The message must be a JSON object with a `type` that you listed, and only the listed fields:
`{"type": "openProduct", "id": 7}`. A number must be a number, and not `"7"`. A message of more
than 10000 characters is rejected without reading it. Lists and objects inside a message are not
supported.

**Take the origin from the web view, never from the message.** The address that the web view shows
is not good enough either: a page inside the page may have sent it, or the page may have changed
since. Without an origin, the answer is always `RejectionReason.origin`. If it is not known whether
the main page sent it, the answer is the same, unless you set `allowSubframes`.

### Which package tells you the origin

| Bridge | Origin | Main frame |
|---|---|---|
| webview_flutter, `addJavaScriptChannel` | **No.** The message has only its text | No |
| flutter_inappwebview, `addJavaScriptHandler` | **No.** The callback gets only the arguments | No |
| flutter_inappwebview, `addWebMessageListener` | Yes. Null for `file:` and `content:` pages | Yes |

With a bridge that does not tell you the origin, pass null. Every message is then rejected, which is
the honest answer: `checkMessage` cannot make these bridges safe. Do not pass a fixed origin to get
around it.

```dart
// flutter_inappwebview
onWebViewCreated: (controller) async {
  await controller.addWebMessageListener(
    WebMessageListener(
      jsObjectName: 'shopApp',
      allowedOriginRules: {'https://shop.example.com'},
      onPostMessage: (message, sourceOrigin, isMainFrame, replyProxy) {
        final text = message?.data;
        if (text is! String) return;
        final decision = shop.checkMessage(
          text,
          origin: sourceOrigin,
          isMainFrame: isMainFrame,
        );
        if (!decision.isAllowed) return;
        final json = jsonDecode(text) as Map<String, Object?>;
        // Use json['type'] and its fields.
      },
    ),
  );
  await controller.loadUrl(
    urlRequest: URLRequest(url: WebUri('https://shop.example.com')),
  );
},
```

In the page: `shopApp.postMessage(JSON.stringify({type: 'openProduct', id: 7}))`.

Add the listener before the page loads. On an old Android System WebView without this feature,
flutter_inappwebview adds nothing and reports no error, so the page finds no `shopApp`. Never use
`{'*'}` as the origin rules.

If you must use a bridge without an origin, open only your own pages in that web view, load no
scripts of others, let a message do only harmless things, and do not let it read data.

## 4. Network

- [Certificate pinning](certificate_pinning.md) covers the requests of your Dart code. It does **not**
  cover a web view, which has its own network code.
- Block http for the whole app: `cleartextTrafficPermitted="false"` in Android's network security
  configuration, and no `NSAllowsArbitraryLoads` or `NSAllowsArbitraryLoadsInWebContent` on iOS.
- Do not add a token to the headers of a page on a host that you do not control.

## 5. Permission for the action

An allowed message comes from your page and has the right form. If your page has a hole (XSS), the
attacker's script has the same origin, and its messages are allowed.

- Never pay, delete or change an account only because a message asked for it. Show it in the app
  and let the user confirm it.
- Do not give a token, contact or file to a page as the answer to a message.
- Your server checks each action as if it came from anyone.

## Test it

```dart
test('web view', () {
  expect(shop.checkNavigationText('https://shop.example.com/a').isAllowed, isTrue);
  expect(shop.checkNavigationText('https://shop.example.com.evil.com/').isAllowed, isFalse);
  expect(
    shop.checkMessage('{"type":"close"}', origin: null, isMainFrame: true).reasons,
    {RejectionReason.origin},
  );
});
```

Then test your wiring in the app, on both platforms. On a test page of your own, add a link to
another site, a `javascript:` link, an iframe from another host that sends a message, and a message
with an extra field. None of them may have an effect.

## Good pages and messages that are rejected

- A login or payment page on another host, such as 3-D Secure. Add each host, or open it in the
  browser of the system, which is better for a login.
- `www.` and other subdomains. List each one.
- `mailto:`, `tel:` and store links. Handle the ones that you want yourself, before the policy.
- On iOS, pages inside a page also reach the callback, for example a video or a captcha. You may
  allow other rules for those, as they cannot use a bridge that checks the origin.
- `7.0` where a whole number is expected.

## Platforms and unknown results

The policy is only Dart, and gives the same answer on every platform. An address that it cannot read
is `malformed`. An origin or frame that is not known is rejected, and never taken as safe.

It does **not** protect against a hole in an allowed page, the requests inside a page, wrong settings,
a changed app, or a server that trusts the app.

## Sources

- [WebViewClient](https://developer.android.com/reference/android/webkit/WebViewClient) and
  [WebSettings](https://developer.android.com/reference/android/webkit/WebSettings)
- [WebMessageListener](https://developer.android.com/reference/androidx/webkit/WebViewCompat.WebMessageListener)
- [webview_flutter](https://pub.dev/packages/webview_flutter) and
  [flutter_inappwebview](https://pub.dev/packages/flutter_inappwebview)
