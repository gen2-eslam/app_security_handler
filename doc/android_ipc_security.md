# Requests from other Android apps

Other apps on the device can open the exported parts of your app, and send anything to them.
This page shows how to check that in your app's own Kotlin code. It is for Android 11 and later,
like the whole package.

## What is automatic, and what is not

| Topic | The package does it | You must do it |
|---|---|---|
| Exported parts | `insecureSettings` lists those that every app can open, when you turn it on | Close them, or check who calls |
| Intents | Nothing | `IntentPolicy.check` first in every exported activity, service and receiver |
| An intent inside an intent | Nothing | `IntentPolicy.forward` before you start it |
| Receivers that you register in code | Nothing | `InternalReceiver.register` |
| Services, AIDL, `Messenger`, providers | Nothing | `CallerPolicy` in every method |
| `PendingIntent` | Nothing | See [PendingIntent](#pendingintent) |
| Files that you share | Nothing | See [providers and files](#providers-and-files) |
| Windows over your app | Only after you turn on the [screen protection](screen_protection.md) | Turn it on for the pages that need it |

Starting the package protects none of these entry points. It cannot see them.

The helpers are in `com.appsecurity.app_security_handler.ipc`. They answer with a
`RequestDecision`: `isAllowed`, and `reasons` that name the broken rules and never a value.
A rejected request is no proof of an attack. An allowed one only has the expected form: still
ask for the login and the confirmation that the screen needs.

`RejectedRequests.report(decision)` tells Dart about a rejection. It can be called before Flutter
runs. It keeps at most 20 that wait, and drops the rest.

## Exported parts

The best check is a part that nobody else can open:

```xml
<activity android:name=".InternalActivity" android:exported="false" />
```

If only your own apps need it, use a permission with the level `signature`. Without
`protectionLevel` it is `normal`, and then every app gets it:

```xml
<permission
    android:name="com.example.shop.permission.SYNC"
    android:protectionLevel="signature" />
<service
    android:name=".SyncService"
    android:exported="true"
    android:permission="com.example.shop.permission.SYNC" />
```

`insecureSettings` reports:

| `details` | Meaning | Fix |
|---|---|---|
| `exported:<class>` | Every app can open it, because it has no permission or a `normal` one | `android:exported="false"`, or a `signature` permission |
| `exportedPath:<class>` | The provider is protected, but a `<path-permission>` has a `normal` permission. Android lets a caller in with either one | A `signature` permission for the path too |
| `undefinedPermission:<name>` | A part of your app needs this permission, whose name starts with your application ID, and it does not exist. Nobody has it now, but another app can define it and get in. Mostly a typing mistake | Correct the name, or define it |
| `normalPermission:<name>` | Your app defines this permission, and every app gets it | `android:protectionLevel="signature"` |

It does not see these:

- A missing permission whose name does not start with your application ID. Android gives the same
  answer for a permission of an app that yours cannot see. Android Lint finds these mistakes
  with `CustomPermissionTypo`.
- A `dangerous` permission that the user gives to another app.
- Parts that are turned off now and that your app turns on later. It finds them at the next check.
- Receivers that are registered in code.
- Which folders a `FileProvider` shares, and which files it gave to others.
- Whether your code checks its callers. If it does, put the finding in `acceptedSettings`.

It never reports the launcher activity, although every app can open it. So check its intents.

## Intents

An intent filter is not a check. Another app can name your class and then send any action,
address and extra. `IntentPolicy` rejects everything that you did not name. Use one policy for
each action:

```kotlin
class MainActivity : FlutterActivity() {
    private val launch =
        IntentPolicy(
            actions = setOf(Intent.ACTION_MAIN),
            categories = setOf(Intent.CATEGORY_LAUNCHER, Intent.CATEGORY_DEFAULT),
            removeUnknownExtras = true,
        )
    private val links =
        IntentPolicy(
            actions = setOf(Intent.ACTION_VIEW),
            data = listOf(UriRule("https", "shop.example.com", "/orders")),
            categories = setOf(Intent.CATEGORY_DEFAULT, Intent.CATEGORY_BROWSABLE),
            removeUnknownExtras = true,
        )

    override fun onCreate(savedInstanceState: Bundle?) {
        // Before super, because Flutter reads the intent there.
        if (!isExpected(intent)) intent = Intent(this, MainActivity::class.java)
        super.onCreate(savedInstanceState)
    }

    override fun onNewIntent(intent: Intent) {
        if (isExpected(intent)) super.onNewIntent(intent)
    }

    private fun isExpected(intent: Intent): Boolean {
        val policy = if (intent.action == Intent.ACTION_VIEW) links else launch
        val decision = policy.check(this, intent)
        RejectedRequests.report(decision)
        return decision.isAllowed
    }
}
```

This matters for Flutter too: `FlutterActivity` reads extras such as `route`, so another app could
choose the first page.

**Before you use it, test every way into your app.** Push messages and other packages open the
activity with actions and extras of their own. With the code above those are rejected or taken
out, and then a tap on a notification does nothing. Add their actions, and name their extras in
`extras`. `flutter run` also sends extras, such as the one for profiling.

What `IntentPolicy` checks:

| Part | Rule |
|---|---|
| Action, categories | Only the named ones |
| `data` | `UriRule`: scheme, host, port and folder. No user name, no `..`, at most 2048 characters. It does **not** check the query: use `DeepLinkPolicy` in Dart for that |
| Type | Only the named ones. `image/*` allows all pictures. It is what the sender says, and not what the file is |
| Extras | Name, type, and a range, length or pattern |
| Intent, `PendingIntent` and other objects | Rejected, unless you name one with `ExtraRule.parcelable`. What is in it is not checked |
| `ClipData` | Rejected without a `ClipRule` |
| Access to files | Rejected without `allowUriPermissions` |
| Selector, another target | Always rejected |
| Something that cannot be read | `malformed`. It does not crash the app |

### Shared files

Android adds a `ClipData` and access to the file to everything that is shared:

```kotlin
val pictures = listOf(UriRule.contentOfOtherApps())
val share =
    IntentPolicy(
        actions = setOf(Intent.ACTION_SEND),
        mimeTypes = setOf("image/*"),
        extras =
            mapOf(
                Intent.EXTRA_STREAM to ExtraRule.uri(pictures, required = true),
                Intent.EXTRA_TEXT to ExtraRule.text(maxLength = 500),
            ),
        clipData = ClipRule(uris = pictures, maxTextLength = 500),
        allowUriPermissions = true,
    )
```

`contentOfOtherApps` refuses `file:` addresses and the providers of your own app. Otherwise
another app could make yours read and send its own private files. Still limit how much you read,
do not use the file name that the other app gives, and check what the file really is.

### An intent inside an intent

An app that starts an intent from an extra lends its rights to the sender. Avoid it. If you need it:

```kotlin
val outer =
    IntentPolicy(
        actions = setOf("com.example.shop.LOGIN"),
        extras = mapOf("next" to ExtraRule.parcelable(Intent::class.java, required = true)),
    )
val inner =
    IntentPolicy(
        actions = setOf(Intent.ACTION_VIEW),
        extras = mapOf("order" to ExtraRule.int(1..999_999)),
    )

fun continueAfterLogin(activity: Activity) {
    val decision = outer.check(activity, activity.intent)
    RejectedRequests.report(decision)
    if (!decision.isAllowed) return
    val next = IntentCompat.getParcelableExtra(activity.intent, "next", Intent::class.java)
    val target = ComponentName(activity, "com.example.shop.OrderActivity")
    val forwarded = inner.forward(activity, next, setOf(target))
    RejectedRequests.report(forwarded.decision)
    forwarded.intent?.let(activity::startActivity)
}
```

`forward` returns a new intent with only the checked parts, for one of the targets. It refuses a
part of your app that is not exported, and it copies no flags. It is for activities only.

- Your app can hold a permission that the sender does not have. Only name targets that are safe
  for everybody.
- Up to Android 17, Android itself can add access to the file when you start an `ACTION_SEND`.
- Android only finds a target in another app if your app can see it, so add it to `<queries>`.

[`IntentSanitizer`](https://developer.android.com/reference/androidx/core/content/IntentSanitizer)
of AndroidX Core 1.9 does a similar job. Use it if your app has that library and you want a
cleaned copy of an intent that is not for an activity. It does not refuse parts that are not
exported, and it does not limit the values of an extra. This package does not need it.

### Who sent an intent

**Do not decide by the sender of an intent.** `getReferrer()` can be forged. `getCallingActivity()`
says who gets the result, and is null without `startActivityForResult`. `IntentPolicy` makes no
claim about the sender.

Since Android 14 the sender can choose to show who it is, with
`ActivityOptions.setShareIdentityEnabled(true)`. Use that only between apps that agreed on it:

```kotlin
fun isFromPartner(activity: Activity, callers: CallerPolicy): Boolean {
    val uid =
        if (Build.VERSION.SDK_INT >= 34) activity.launchedFromUid else Process.INVALID_UID
    return callers.checkUid(uid).isAllowed
}
```

It answers for the first intent of the activity and not for `onNewIntent`. Android 15 has
`getCurrentCaller()` for that. Your own app is allowed too, so do not give a changeable
`PendingIntent` of it to others. Tested on an emulator with Android 17 only.

## PendingIntent

Who holds a `PendingIntent` can use it with the rights of your app. The package cannot check
yours while the app runs. Name the class, and make it unchangeable:

```kotlin
fun openOrder(context: Context, order: Int): PendingIntent =
    PendingIntent.getActivity(
        context,
        order,
        Intent(context, MainActivity::class.java).setAction("com.example.shop.ORDER")
            .putExtra("order", order),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )
```

- Use `FLAG_MUTABLE` only where Android must fill something in, such as the answer to a
  notification. Then the intent must name the class. Otherwise another app can choose the target.
- The activity that it opens is mostly exported, so another app can send the same intent. Check
  `order` again.
- Add `FLAG_ONE_SHOT` if it should work once.
- Never start a `PendingIntent` from outside to find out who sent it.

## Broadcast receivers

```kotlin
val receiver =
    InternalReceiver.register(
        context,
        IntentFilter("com.example.shop.SYNCED"),
        IntentPolicy(
            actions = setOf("com.example.shop.SYNCED"),
            extras = mapOf("count" to ExtraRule.int(0..1000)),
        ),
    ) { intent -> println(intent.getIntExtra("count", 0)) }
// Later: context.unregisterReceiver(receiver)
```

| Android | How other apps are kept out |
|---|---|
| 13 and later | `RECEIVER_NOT_EXPORTED` |
| 11 and 12 | Those have no such flag. A `signature` permission of your app protects it |

AndroidX Core 1.9 and later adds that permission to your manifest, as
`<application ID>.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`. If it is missing, `register` throws an
`IllegalStateException` on Android 11 and 12 instead of leaving the receiver open. So test on one
of them.

- On Android 11 and 12 some parts of the system, such as Bluetooth, do not have the permission.
  Their broadcasts do not arrive. Use the helper for broadcasts of your own app.
- Also name the receiver of what you send: `intent.setPackage(context.packageName)`. Otherwise
  other apps can read it.
- A receiver in the manifest needs `android:exported="false"`. If it must be exported, call
  `IntentPolicy.check` first in `onReceive`.

## Services, AIDL and Messenger

If all callers have your certificate, a `signature` permission is enough. For an app of somebody
else, compare its name and its certificate:

```kotlin
class PriceService : Service() {
    private val callers by lazy {
        CallerPolicy(
            this,
            listOf(
                TrustedCaller(
                    "com.example.partner",
                    "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
                ),
            ),
        )
    }

    private val binder =
        object : Binder() {
            // With AIDL, do the same in each method of the Stub.
            override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
                val decision = callers.check()
                RejectedRequests.report(decision)
                if (!decision.isAllowed) throw SecurityException()
                return super.onTransact(code, data, reply, flags)
            }
        }

    override fun onBind(intent: Intent): IBinder = binder
}
```

The hash is the SHA-256 of the certificate in base64, as in `androidCertificateHashes`.

- **Check in each call, and not in `onBind`.** Android calls `onBind` on the main thread and not
  for the caller, and keeps the answer for the next app. There `check` says `callerUnknown`.
- **Other threads:** read `Binder.getCallingUid()` before the work moves to another thread or
  coroutine, and give it to `checkUid`. On another thread Android names your own app.
- **`clearCallingIdentity`:** check before it. After it `check` says `callerUnknown`, and `checkUid` would
  get your own UID, which is allowed.
- **`Messenger`:** use `callers.checkUid(message.sendingUid)` in `handleMessage`.
- **Calls from your own process** are no Binder calls, so `check` rejects them. Use
  `checkUid(Binder.getCallingUid())` directly in the method if you need both.
- Never use a package name or a UID that the caller sent.
- Apps can share one UID. Android does not say which one calls, so every app of it that Android
  shows must be in the list.
- An app that changed its key also matches with its earlier certificate. An app with several
  signers never matches.
- Android shows your app who uses its services and providers. Otherwise add the app to
  `<queries>`. An app that is hidden is `callerUnknown`.
- On a rooted device somebody can change what Android answers.

## Providers and files

```kotlin
class PriceProvider : ContentProvider() {
    private val callers by lazy { CallerPolicy(context!!, emptyList()) }

    /** First in every method: query, insert, update, delete, call and openFile. */
    private fun checkCaller() {
        // Also works for a call from the same process.
        val decision = callers.checkUid(Binder.getCallingUid())
        RejectedRequests.report(decision)
        if (!decision.isAllowed) throw SecurityException()
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        checkCaller()
        val folder = File(context!!.filesDir, "prices").canonicalFile
        val file = File(folder, uri.lastPathSegment ?: throw FileNotFoundException()).canonicalFile
        // The last part can have an encoded slash and two dots.
        if (file.parentFile != folder || mode != "r") throw FileNotFoundException()
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
    }

    override fun query(
        uri: Uri, columns: Array<String>?, where: String?, values: Array<String>?, order: String?,
    ): Cursor? {
        checkCaller()
        return null
    }

    override fun onCreate() = true
    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = throw SecurityException()
    override fun delete(uri: Uri, where: String?, values: Array<String>?) = throw SecurityException()
    override fun update(
        uri: Uri, content: ContentValues?, where: String?, values: Array<String>?,
    ) = throw SecurityException()
}
```

- `permission` protects `call()` less than the rest: Android does not check the permissions of the
  provider for it. Check the caller yourself.
- Put values of the caller in `selectionArgs`, and never in the text of an SQL command.
- `CallerPolicy` also rejects an app that your app gave access to one address. Do not use both.

To share a file, use `FileProvider` of AndroidX:

- `android:exported="false"` and `android:grantUriPermissions="true"`. That is correct, and
  `insecureSettings` does not report it.
- Share one folder that only has files to share. Never use `<root-path>`, or `path="."` for all files.
- Give access with `FLAG_GRANT_READ_URI_PERMISSION` to one app, and not write access.

## Windows over your app

Another app can draw over yours, so that the user taps something else than they see. Use
[`SensitivePage`](screen_protection.md#sensitive-pages), which turns on both of these:

| Protection | Android | What it does not do |
|---|---|---|
| `setOverlayBlocking` | 12 and later | It does not hide windows of the system, such as the keyboard |
| `setObscuredTouchBlocking` | All | Android only drops a touch if a window covers that point. One that covers other parts of the screen is not noticed |

They protect the Flutter activity. Other activities of your app need
`window.setHideOverlayWindows(true)` and `filterTouchesWhenObscured`.

## Test it with adb

Only test your own app. Use a build that is installed on your own device or emulator:

```sh
APP=com.example.shop

# What is exported, and with which permission:
adb shell dumpsys package $APP

# Must not open a page: a wrong host, a hidden host, a wrong folder, an extra for Flutter.
adb shell am start -n $APP/.MainActivity -a android.intent.action.VIEW -d 'https://evil.example/orders'
adb shell am start -n $APP/.MainActivity -a android.intent.action.VIEW -d 'https://shop.example.com@evil.example/orders'
adb shell am start -n $APP/.MainActivity -a android.intent.action.VIEW -d 'https://shop.example.com/orders/%2e%2e/admin'
adb shell am start -n $APP/.MainActivity -a android.intent.action.MAIN --es route /admin

# Must fail with a SecurityException:
adb shell am start -n $APP/.InternalActivity
adb shell content query --uri content://$APP.prices/all

# Must not arrive:
adb shell am broadcast -p $APP -a com.example.shop.SYNCED --ei count 5
```

Then test what must still work: the icon, a real link from a browser, a notification, sharing.

adb runs as the user `shell`, which has more rights than an app. It also cannot send an intent
inside an intent. For that, and for the certificate of a caller, write a small second app.

## Honest requests that are rejected

- A link with characters that should be encoded, such as `|` or a space, is `malformed`.
- A browser, the launcher or a push package adds extras: use `removeUnknownExtras`, or name them.
- A browser adds `BROWSABLE` to a link. Name that category.
- Another app shares a type such as `*/*`, or text with a format. Read a text with
  `getCharSequenceExtra`.
- A partner got a new certificate without a proof from the old one: add the new hash first.

## What this does not protect

- Entry points where you do not call it, and those of other packages in your app.
- What a request means. An allowed link can still ask for a payment that the user does not want.
- Against an app that the user gave rights to, such as an accessibility service.
- On a device where somebody changes your app or Android. Your server must decide about
  everything that matters.
- Before Android 13, Android creates all objects in the extras as soon as one is read. Then
  `IntentPolicy` can reject them only after that. `removeUnknownExtras` does not change this.

The rules have unit tests with a fake Android. Those do not prove how a real bundle, a real
caller or a real broadcast behaves on each version.
