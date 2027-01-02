package com.appsecurity.lab.target

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Binder
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.Parcelable
import android.os.Process
import com.appsecurity.app_security_handler.ipc.CallerPolicy
import com.appsecurity.app_security_handler.ipc.ClipRule
import com.appsecurity.app_security_handler.ipc.ExtraRule
import com.appsecurity.app_security_handler.ipc.IntentPolicy
import com.appsecurity.app_security_handler.ipc.UriRule

const val ORDER = "com.appsecurity.lab.ORDER"
const val SHOW = "com.appsecurity.lab.SHOW"
private const val NEXT_ORDER = "com.appsecurity.lab.NEXT_ORDER"
private const val NEXT_FILE = "com.appsecurity.lab.NEXT_FILE"

val orderPolicy =
    IntentPolicy(
        actions = setOf(ORDER),
        extras =
            mapOf(
                "order" to ExtraRule.int(1..999_999, required = true),
                "note" to ExtraRule.text(maxLength = 20),
            ),
    )

class OrderActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        LabApp.report("decision", "order", orderPolicy.check(this, intent))
        log("sender", "order", sender(this, trustedCompanion(this)))
        finish()
    }

    /** `isFromPartner` of doc/android_ipc_security.md. */
    private fun sender(
        activity: Activity,
        callers: CallerPolicy,
    ) = callers.checkUid(
        if (Build.VERSION.SDK_INT >= 34) activity.launchedFromUid else Process.INVALID_UID,
    )
}

/** Receives a shared file, as in "Shared files" of the same page. */
class ShareActivity : Activity() {
    private val pictures = listOf(UriRule.contentOfOtherApps())
    private val share =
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

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (LabApp.report("decision", "share", share.check(this, intent))) {
            val uri = intent.read<Uri>(Intent.EXTRA_STREAM)!!
            val text =
                contentResolver.openInputStream(uri)!!.use { it.readBytes().decodeToString() }
            log("read", "entry" to "share", "text" to text)
        }
        finish()
    }
}

/** "An intent inside an intent" of the same page. */
class ForwardActivity : Activity() {
    private val outer =
        IntentPolicy(
            actions = setOf(NEXT_ORDER, NEXT_FILE),
            extras = mapOf("next" to ExtraRule.parcelable(Intent::class.java, required = true)),
        )

    /** Names a file of this app on purpose, to see what Android does with it. */
    private val ownFile = listOf(UriRule("content", "com.appsecurity.lab.protected.files"))
    private val file =
        IntentPolicy(
            actions = setOf(Intent.ACTION_SEND, SHOW),
            mimeTypes = setOf("image/*"),
            extras = mapOf(Intent.EXTRA_STREAM to ExtraRule.uri(ownFile, required = true)),
        )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (LabApp.report("decision", "outer", outer.check(this, intent))) forward()
        finish()
    }

    private fun forward() {
        val next = intent.read<Intent>("next")
        val forwarded =
            if (intent.action == NEXT_ORDER) {
                val order = ComponentName(this, OrderActivity::class.java)
                // Not exported. It is named here to prove that forward still refuses it.
                val internal = ComponentName(this, InternalActivity::class.java)
                orderPolicy.forward(this, next, setOf(order, internal))
            } else {
                file.forward(
                    this,
                    next,
                    setOf(ComponentName(COMPANION, "$COMPANION.ReceiveActivity")),
                )
            }
        LabApp.report("decision", "forward", forwarded.decision)
        val clean = forwarded.intent ?: return
        val before = clean.grantsRead()
        startActivity(clean)
        log("started", "entry" to "forward", "before" to before, "after" to clean.grantsRead())
    }

    private fun Intent.grantsRead() = flags and Intent.FLAG_GRANT_READ_URI_PERMISSION != 0
}

/** Not exported. */
class InternalActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        log("opened", "entry" to "internal")
        finish()
    }
}

/** What only this app can do to itself. The runner picks one of these by its name. */
class SelfActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        when (intent.getStringExtra("scenario")) {
            "internal" -> startActivity(Intent(this, InternalActivity::class.java))
            "broadcast" -> LabApp.sendOwnBroadcast(this, 7)
            "badBroadcast" -> LabApp.sendOwnBroadcast(this, 9999)
            "service" -> callOwnService()
            "provider" -> queryOwnProvider()
            "flood" -> flood()
        }
    }

    private fun callOwnService() {
        val policy = trustedCompanion(this)
        // The same that a method of a service does when this process calls it.
        logCheck("ownMainThread", policy)
        Thread { logCheck("ownThread", policy) }.start()
        val worker = HandlerThread("worker").apply { start() }
        Handler(worker.looper).post { logCheck("ownHandlerThread", policy) }
        log("decision", "ownCheckUid", policy.checkUid(Binder.getCallingUid()))
    }

    private fun queryOwnProvider() {
        val uri = Uri.parse("content://$packageName.prices/wrongHash")
        contentResolver.query(uri, null, null, null, null)?.use {
            log("answer", "entry" to "ownProvider", "rows" to it.count)
        }
    }

    /** More rejections than the queue keeps, while nobody in Dart listens. */
    private fun flood() {
        repeat(30) { LabApp.report("decision", "flood", orderPolicy.check(this, Intent("x"))) }
        startActivity(Intent(this, MainActivity::class.java).setAction(Intent.ACTION_MAIN))
    }
}

/** Only after the policy allowed the intent. The getter with a class needs Android 13. */
@Suppress("DEPRECATION")
private fun <T : Parcelable> Intent.read(name: String): T? = getParcelableExtra(name)

fun trustedCompanion(context: Context) = callerPolicy(context, "trusted")
