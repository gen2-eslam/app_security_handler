package com.appsecurity.lab.companion

import android.app.Activity
import android.app.ActivityOptions
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.graphics.Rect
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.Parcel
import android.os.StrictMode
import android.util.Log
import org.json.JSONObject

/** The only app that this one talks to. There is no way to give it another one. */
private const val TARGET = "com.appsecurity.lab.protected"
private const val CLASSES = "com.appsecurity.lab.target"
private const val SYNCED = "com.appsecurity.lab.SYNCED"
private const val GRANT = Intent.FLAG_GRANT_READ_URI_PERMISSION
private val OWN_FILE = Uri.parse("content://com.appsecurity.lab.companion.files/picture")
private val FILE_OF_TARGET = Uri.parse("content://$TARGET.files/picture")

/** One line for the runner. All the data of this lab is made up. */
fun log(
    event: String,
    vararg values: Pair<String, Any>,
) {
    val line = JSONObject(mapOf("from" to "companion", "event" to event, *values))
    Log.i("AshLab", "LAB $line")
}

/** Sends one of a fixed list of requests, once. The runner only says which. */
class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val name = intent.getStringExtra("scenario") ?: return
        try {
            send(name)
        } catch (e: RuntimeException) {
            // For example if Android itself refuses it.
            log("refused", "error" to e.javaClass.simpleName)
        }
    }

    private fun send(name: String) {
        when (name) {
            "order" -> open(order())
            "orderNote" -> open(order().putExtra("note", "sample"))
            "orderAction" -> open(order().setAction("com.appsecurity.lab.OTHER"))
            "orderUnknownExtra" -> open(order().putExtra("admin", true))
            "orderWrongType" -> open(order().putExtra("order", "7"))
            "orderRange" -> open(order().putExtra("order", -1))
            "orderLongNote" -> open(order().putExtra("note", "x".repeat(21)))
            "orderParcel" -> open(order().putExtra("order", CompanionParcel()))
            "orderUnknownParcel" -> open(order().putExtra("other", CompanionParcel()))
            "orderGrant" -> open(order().addFlags(GRANT))
            "orderSelector" ->
                open(order().apply { selector = Intent(Intent.ACTION_MAIN).setPackage(TARGET) })
            "orderPackage" -> open(order().setPackage(packageName))
            "orderShareIdentity" -> openWithIdentity(order())

            "internal" -> open(explicit("InternalActivity"))
            "nextOrder" -> open(next("NEXT_ORDER", order()))
            "nextInternal" -> open(next("NEXT_ORDER", order("InternalActivity")))
            "nextGrant" -> open(next("NEXT_ORDER", order().addFlags(GRANT)))
            "nextForeign" ->
                open(
                    next("NEXT_ORDER", order().setClassName(packageName, "$packageName.ReceiveActivity")),
                )
            "nextNotAnIntent" -> open(next("NEXT_ORDER", Rect(1, 2, 3, 4)))
            "nextSendFile" -> openNextFile(Intent.ACTION_SEND)
            "nextShowFile" -> openNextFile("com.appsecurity.lab.SHOW")

            "shareOwn" -> open(share(OWN_FILE).addFlags(GRANT))
            "shareOwnNoFlag" -> open(share(OWN_FILE))
            "shareFileOfTarget" -> open(share(FILE_OF_TARGET))
            "shareFileOfTargetWithUser" ->
                open(share(Uri.parse("content://0@$TARGET.files/picture")))
            "sharePath" -> {
                // Android stops an app that sends such an address, unless it turns this off.
                StrictMode.setVmPolicy(StrictMode.VmPolicy.LAX)
                open(share(Uri.parse("file:///data/data/$TARGET/files/private.txt")))
            }

            "main" -> open(launch("MainActivity"))
            "mainRoute" -> open(launch("MainActivity").putExtra("route", "/admin"))
            "plainRoute" -> open(launch("PlainActivity").putExtra("route", "/admin"))
            "noRoute" -> open(launch("NoRouteActivity").putExtra("route", "/admin"))
            "mainAction" -> open(launch("MainActivity").setAction("com.appsecurity.lab.OTHER"))
            "linkImplicit" ->
                open(Intent(Intent.ACTION_VIEW, Uri.parse("ashlab://orders/7")).setPackage(TARGET))
            "link" -> open(link("ashlab://orders/7?tab=open"))
            "linkQuery" -> open(link("ashlab://orders/7?tab=admin"))
            "linkHost" -> open(link("ashlab://evil/7"))
            "linkUser" -> open(link("ashlab://orders@evil/7"))
            "linkPlain" -> open(link("ashlab://orders/7?tab=open", "PlainActivity"))
            "linkPlainHost" -> open(link("ashlab://evil/7", "PlainActivity"))
            "linkPlainDots" -> open(link("ashlab://orders/a/../7", "PlainActivity"))
            "linkPlainParameter" -> open(link("ashlab://orders/7?next=x", "PlainActivity"))

            "serviceTrusted", "serviceWrongHash", "serviceWrongName" ->
                withService(policyOf(name)) { call(it, 1) }
            "messengerTrusted", "messengerWrongHash" ->
                withService("messenger-${policyOf(name)}", ::callMessenger)
            "broadcast" ->
                withService("trusted") {
                    sendBroadcast(Intent(SYNCED).setPackage(TARGET).putExtra("count", 5))
                    log("sent")
                    // Then the app sends the same to itself, so that silence means something.
                    Handler(Looper.getMainLooper()).postDelayed({ call(it, 2) }, 1000)
                }

            "providerTrusted", "providerWrongHash" -> query("${policyOf(name)}/all")
            "providerFile" -> read(Uri.parse("content://$TARGET.prices/trusted/list.txt"))
            "providerFileOutside" ->
                read(Uri.parse("content://$TARGET.prices/trusted/..%2Fprivate.txt"))
            else -> log("unknownScenario")
        }
    }

    private fun policyOf(name: String) =
        when {
            name.endsWith("WrongHash") -> "wrongHash"
            name.endsWith("WrongName") -> "wrongName"
            else -> "trusted"
        }

    private fun explicit(name: String) = Intent().setClassName(TARGET, "$CLASSES.$name")

    private fun order(name: String = "OrderActivity") =
        explicit(name).setAction("com.appsecurity.lab.ORDER").putExtra("order", 7)

    // In its own task, as the launcher and a browser do.
    private fun launch(name: String) =
        explicit(name).setAction(Intent.ACTION_MAIN).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

    private fun link(
        text: String,
        name: String = "MainActivity",
    ) = launch(name).setAction(Intent.ACTION_VIEW).setData(Uri.parse(text))

    private fun next(
        action: String,
        inner: android.os.Parcelable,
    ) = explicit("ForwardActivity").setAction("com.appsecurity.lab.$action").putExtra("next", inner)

    private fun share(uri: Uri) =
        explicit("ShareActivity").setAction(Intent.ACTION_SEND).setType("image/png")
            .putExtra(Intent.EXTRA_STREAM, uri)

    /** Asks the protected app to give this one access to a file of the protected app. */
    private fun openNextFile(action: String) {
        // First without access, to compare.
        read(FILE_OF_TARGET)
        val inner =
            Intent(action).setType("image/png").putExtra(Intent.EXTRA_STREAM, FILE_OF_TARGET)
                .setClassName(packageName, "$packageName.ReceiveActivity")
        open(next("NEXT_FILE", inner))
    }

    private fun open(intent: Intent) {
        startActivity(intent)
        log("sent")
    }

    private fun openWithIdentity(intent: Intent) {
        if (Build.VERSION.SDK_INT < 34) return
        val options = ActivityOptions.makeBasic().setShareIdentityEnabled(true)
        startActivity(intent, options.toBundle())
        log("sent")
    }

    private fun query(path: String) {
        val uri = Uri.parse("content://$TARGET.prices/$path")
        answer("query") {
            contentResolver.query(uri, null, null, null, null)!!.use { "${it.count} row" }
        }
    }

    private fun read(uri: Uri) = readFile(this, uri)

    private fun withService(
        action: String,
        use: (IBinder) -> Unit,
    ) {
        val connection =
            object : ServiceConnection {
                override fun onServiceConnected(
                    name: ComponentName,
                    service: IBinder,
                ) = use(service)

                override fun onServiceDisconnected(name: ComponentName) = Unit
            }
        val isFound =
            bindService(explicit("PriceService").setAction(action), connection, BIND_AUTO_CREATE)
        if (!isFound) log("refused", "error" to "notFound")
    }

    private fun call(
        service: IBinder,
        code: Int,
    ) {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        answer("binder") {
            service.transact(code, data, reply, 0)
            reply.readException()
            reply.readInt().toString()
        }
        data.recycle()
        reply.recycle()
    }

    private fun callMessenger(service: IBinder) {
        val handler =
            Handler(Looper.getMainLooper()) { message ->
                log("answer", "entry" to "messenger", "result" to message.what.toString())
                true
            }
        Messenger(service).send(
            Message.obtain(null, 1).apply { replyTo = Messenger(handler) },
        )
    }
}

/** What the other app answered, or the exception that it or Android gave. */
private fun answer(
    entry: String,
    ask: () -> String,
) {
    val result =
        try {
            ask()
        } catch (e: Exception) {
            e.javaClass.simpleName
        }
    log("answer", "entry" to entry, "result" to result)
}

fun readFile(
    context: Context,
    uri: Uri,
    entry: String = "read",
) = answer(entry) {
    context.contentResolver.openInputStream(uri)!!.use { it.readBytes().decodeToString() }
}

/** Gets what the protected app forwards, and tries to read the file in it. */
class ReceiveActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        log("received", "grant" to (intent.flags and GRANT != 0))
        @Suppress("DEPRECATION")
        val uri = intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)
        if (uri == FILE_OF_TARGET) readFile(this, uri, "readForwarded")
        finish()
    }
}
