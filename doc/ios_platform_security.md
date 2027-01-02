# iOS: what can reach your app

How other apps, web pages and the system can hand something to your iOS app, and who has to
check it. iOS keeps apps apart: an app cannot see which apps are installed, draw over other
apps or find out that one does, and this package cannot either.

## Overview

| Way in | The system | This package | Your app has to |
|---|---|---|---|
| [Custom URL schemes](#custom-url-schemes) | Opens your app, and does not say who asked | Takes reports of rejected links | Check every link |
| [Universal links](#universal-links) | Checks that the domain is yours | The same | Check every link, set up the domain |
| [Extensions](#extensions) | Runs them in a process of their own | Can block other keyboards | Check what an extension hands over |
| [App groups](#app-groups) | Only lets in apps of your team | Nothing | Check what it reads there |
| [Keychain groups](#keychain-groups) | Only lets in apps of your team | `appIntegrity` compares the team | Share as little as possible |
| [Pasteboard](#pasteboard) | Tells or asks the user when an app reads it | `copySensitive` | Check what the user pastes |
| [Documents](#documents-and-file-sharing) | Gives access to what the user picks | `insecureSettings` | Check each file |
| [Web views](#web-views) | Says which frame sent a message | `WebMessageSenders` | Call it, and check the message |
| [App Intents](#app-intents-and-shortcuts) | Can ask to unlock the device | Nothing | Set the policy, ask before changes |

What was tested:

| Part | Simulator | Needs a real iPhone |
|---|---|---|
| `WebMessageSenders` | Yes, with real web views and no network | |
| `RejectedRequests` | Yes, up to the message that Flutter gets | |
| `insecureSettings` | Yes, with made-up settings | Which files other apps then see |
| Custom URL schemes | No, described from the documentation and Flutter's source | |
| Universal links | No | Yes, with your domain and your signature |
| App groups, Keychain groups and entitlements | No | Yes, the Simulator has no real signature |

## Report what your native code rejects

If your own Swift code rejects something, tell Dart. It arrives in `onRejectedRequest` and in
the callbacks:

```swift
import app_security_handler

RejectedRequests.report(.deepLink, reasons: [.host])
```

It only reports: your code has to stop the request itself. It takes no value from the request,
so none can end up in a log. You can call it from any thread. The first 20 reports wait until
Dart listens. If more than one Flutter engine listens, each gets the new ones, but the ones
that waited go to the first.

## Custom URL schemes

Any app and any web page can open `myapp://...`. Another app can also register the same scheme,
and then iOS does not define which one opens. So:

- Never put a secret in such a link, such as a login token. Another app could get it. Use a
  universal link, or `ASWebAuthenticationSession` with PKCE for a login.
- Treat every part of the link as if an attacker wrote it. Check it in Dart before you open a
  page, and ask before you change or send something.

`insecureSettings` does not report a scheme. It is a normal setting, and an app cannot ask
whether another one uses the same. Look at `CFBundleURLTypes` when you review a build.

### Where a link arrives

| App | Not running | Running |
|---|---|---|
| With scenes, as Flutter makes it now | `scene(_:willConnectTo:options:)`, in `urlContexts` or `userActivities` | `scene(_:openURLContexts:)`, or `scene(_:continue:)` for a universal link |
| Without scenes | `application(_:open:options:)`, or `application(_:continue:restorationHandler:)` for a universal link | The same |

Flutter takes the link there and gives it to your `Router` or `Navigator`. This is on by default
since Flutter 3.27. Know this about it:

- It passes on every address, also of files, and checks nothing. Check the link in Dart, before
  a page opens.
- If nothing in Dart takes a universal link, or a link that started the app, Flutter asks iOS
  to open it again.
- If a package such as `app_links` handles your links, set `FlutterDeepLinkingEnabled` to
  `false` in `Info.plist`. Otherwise both get the link, and one may go around your check.

### `sourceApplication` is no proof

iOS only fills it in for apps of your own team. For every other app it is `nil`, so you cannot
tell a good app from a bad one. Do not allow or trust a link because of it.

## Universal links

An `https` link opens your app only if a file on your domain names the app. No other team can
take such a link, so prefer it to a custom scheme. It proves nothing about who made the link:
anyone can write one to your domain with any values. Check it like a custom scheme.

- Serve `/.well-known/apple-app-site-association` over `https` without a redirect, and list
  only the paths that the app needs.
- Each subdomain needs its own entry in the app and its own file.
- If the app is not installed or the check of the domain failed, the link opens in the browser.
  So your website sees the link too.

### Associated domains

`applinks:example.com?mode=developer` skips Apple's copy of the file and accepts a certificate
that iOS does not trust. iOS only does that in apps with a development signature, and after the
user turned it on. So it is no hole in an app from the App Store, and the package does not
report it. Remove it anyway. To see the entitlements of a finished build:

```sh
codesign -d --entitlements - --xml Payload/Runner.app
```

Look for `mode=developer` and for `get-task-allow`, which lets a debugger attach. Each build that
Xcode puts on your own iPhone has `get-task-allow`, so `insecureSettings` does not report it. A
copy that someone signed again is the job of `appIntegrity` and `unofficialStore`.

## Extensions

A share extension, widget or keyboard of your app is a program of its own. The checks of this
package run in the app and not there. What an extension hands over can come from any app, for
example through the share sheet, so check it again in the app.

Keyboards of other apps can read what the user types, except in password fields. You can
[block them](screen_protection.md#keyboards). iOS lets an app reject no other kind of extension.

## App groups

Only apps and extensions of your team can open a shared container. Each of them can read and
change everything in it. Put no secrets there, and check what you read: an old or weak app of
yours may have written it. iOS returns no folder if the group is not in the entitlements:

```swift
import Foundation

func sharedFolder() -> URL? {
  FileManager.default.containerURL(
    forSecurityApplicationGroupIdentifier: "group.com.example.shared")
}
```

## Keychain groups

By default only your app can read its items. With Keychain Sharing, each app of your team in the
group can. Name the private group for what the other apps do not need, and keep an item on this
device:

```swift
import Foundation
import Security

func save(_ token: Data) -> OSStatus {
  let item: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrAccount as String: "token",
    // The team ID and the bundle ID: the group that only this app has.
    kSecAttrAccessGroup as String: "A1B2C3D4E5.com.example.app",
    kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    kSecValueData as String: token,
  ]
  return SecItemAdd(item as CFDictionary, nil)
}
```

## Pasteboard

Every app can read the general pasteboard. iOS tells or asks the user if they did not paste
themselves. [`copySensitive`](api_reference.md) removes the text after a time and keeps it off the
user's other devices, but an app can read it until then. What the user pastes into your app can
come from anywhere: check it.

## Documents and file sharing

`insecureSettings` reports who can open the app's `Documents` folder:

| `details` | Set in `Info.plist` | Meaning |
|---|---|---|
| `fileSharing` | `UIFileSharingEnabled` | A computer can read the folder |
| `fileSharing:otherApps` | `UISupportsDocumentBrowser`, or `UIFileSharingEnabled` with `LSSupportsOpeningDocumentsInPlace` | The user can also open and change the files from the Files app and other apps |

If you need it, put only the user's documents in `Documents`, and everything else in
`Application Support`. `LSSupportsOpeningDocumentsInPlace` alone is about the files of other apps
and is not reported. Document types are not reported either: they only say what you can open.

A file from another app can have any name and any content. Do not trust its ending, set a
limit for its size, and do not use its name as a path:

```swift
import Foundation

func read(_ url: URL, limit: Int = 5_000_000) -> Data? {
  let hasAccess = url.startAccessingSecurityScopedResource()
  defer { if hasAccess { url.stopAccessingSecurityScopedResource() } }
  guard url.isFileURL, let file = try? FileHandle(forReadingFrom: url) else { return nil }
  defer { try? file.close() }
  guard let data = try? file.read(upToCount: limit + 1), data.count <= limit else { return nil }
  return data
}
```

## Web views

A `WKScriptMessageHandler` gets messages from every page in the web view, and from every frame in
a page, such as an advertisement. `WebMessageSenders` decides by the frame that sent the message:

```swift
import WebKit
import app_security_handler

final class ShopMessages: NSObject, WKScriptMessageHandler {
  private let senders = WebMessageSenders([WebOrigin(host: "shop.example.com")])

  func userContentController(
    _ controller: WKUserContentController, didReceive message: WKScriptMessage
  ) {
    let reasons = senders.rejectionReasons(for: message)
    guard reasons.isEmpty else {
      RejectedRequests.report(.webMessage, reasons: reasons)
      return
    }
    guard let body = message.body as? [String: String], body["action"] == "close" else {
      RejectedRequests.report(.webMessage, reasons: [.message])
      return
    }
    // Close the page.
  }
}
```

- Scheme, host and port must match exactly. A subdomain needs its own `WebOrigin`.
- Frames are rejected, also those with an allowed origin. `allowsFrames: true` allows the latter.
- Pages without an origin of their own are always rejected: `file:` and `data:` pages, HTML
  without a `baseURL`, and frames with `sandbox`. For pages inside your app, use a
  `WKURLSchemeHandler` and allow its scheme and host.
- It cannot see a script that was put into an allowed page. Keep the handler small, and give it
  nothing that the page may not have.
- It is only for handlers in your own Swift code. Nothing is intercepted: a web view of a Flutter
  package has its own handlers.

Plain http in web views is `http:web` in `insecureSettings`. `isInspectable` is off by default;
leave it off in release builds.

## App Intents and Shortcuts

By default the system can find your intent, and runs it even while the device is locked. Ask for
an unlocked device if it shows or changes something private, and for a confirmation before it
changes something:

```swift
import AppIntents

struct SendReport: AppIntent {
  static let title: LocalizedStringResource = "Send report"
  static let authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication

  func perform() async throws -> some IntentResult {
    try await requestConfirmation()
    // Send it.
    return .result()
  }
}
```

An unlocked Apple Watch can be enough for `requiresAuthentication`; `requiresLocalDeviceAuthentication`
is the stricter one. Set `isDiscoverable` to `false` for an intent that only your own widget uses.
Check the parameters like a link: a shortcut can fill in anything.

## Transport settings

`insecureSettings` also reads the exceptions for single domains:

| `details` | Meaning |
|---|---|
| `http:<domain>` | Plain http is allowed |
| `tls:<domain>` | TLS 1.0 or 1.1 is allowed |
| `forwardSecrecy:<domain>` | `NSExceptionRequiresForwardSecrecy` is `false`: who gets the server's key later can read recorded traffic |

- `NSIncludesSubdomains` is no finding of its own. It makes each of these also count for the
  subdomains.
- `NSAllowsArbitraryLoads` inside a domain is no documented key, so it is not reported. Nor are the
  old names that start with `NSTemporaryException` or `NSThirdPartyException`. Replace them.
- These settings only count for `URLSession` and web views. Dart's own `HttpClient` does not use them.

## Sources

Apple: [URL schemes](https://developer.apple.com/documentation/xcode/defining-a-custom-url-scheme-for-your-app),
[universal links](https://developer.apple.com/documentation/xcode/supporting-universal-links-in-your-app),
[associated domains](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.associated-domains),
[`sourceApplication`](https://developer.apple.com/documentation/uikit/uiapplication/openurloptionskey/sourceapplication),
[app groups](https://developer.apple.com/documentation/xcode/configuring-app-groups),
[Keychain sharing](https://developer.apple.com/documentation/security/sharing-access-to-keychain-items-among-a-collection-of-apps),
[document browser](https://developer.apple.com/documentation/uikit/uidocumentbrowserviewcontroller),
[forward secrecy](https://developer.apple.com/documentation/bundleresources/information-property-list/nsexceptionrequiresforwardsecrecy).
Flutter: [deep linking](https://docs.flutter.dev/ui/navigation/deep-linking),
[scenes](https://docs.flutter.dev/release/breaking-changes/uiscenedelegate).
