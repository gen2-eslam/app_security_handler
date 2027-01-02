package com.appsecurity.lab.target

import android.app.Service
import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Binder
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.Parcel
import android.os.ParcelFileDescriptor
import android.os.Process
import com.appsecurity.app_security_handler.ipc.CallerPolicy
import com.appsecurity.app_security_handler.ipc.TrustedCaller
import java.io.File
import java.io.FileNotFoundException

/** The SHA-256 of nothing, so no certificate has it. */
private const val WRONG_HASH = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="

/** One policy for each case of the lab. An app has only one. */
fun callerPolicy(
    context: Context,
    name: String?,
) = CallerPolicy(
    context,
    listOf(
        when (name) {
            "trusted" -> TrustedCaller(COMPANION, BuildConfig.COMPANION_CERTIFICATE)
            "wrongHash" -> TrustedCaller(COMPANION, WRONG_HASH)
            "wrongName" -> TrustedCaller("com.example.partner", BuildConfig.COMPANION_CERTIFICATE)
            else -> throw IllegalArgumentException()
        },
    ),
)

/** With what Android says about the thread, to explain a wrong answer. */
fun logCheck(
    entry: String,
    callers: CallerPolicy,
) {
    val decision = callers.check()
    log(
        "check",
        "entry" to entry,
        "allowed" to decision.isAllowed,
        "namesOwnProcess" to (Binder.getCallingPid() == Process.myPid()),
        "hasLooper" to (Looper.myLooper() != null),
    )
}

/** The action of the intent is the name of the policy, or `messenger-` and that name. */
class PriceService : Service() {
    override fun onBind(intent: Intent): IBinder {
        val name = intent.action!!.removePrefix("messenger-")
        val callers = callerPolicy(this, name)
        // Too early: here Android does not know the caller.
        logCheck("onBind-$name", callers)
        return if (name == intent.action) binder(name, callers) else messenger(name, callers)
    }

    private fun binder(
        name: String,
        callers: CallerPolicy,
    ) = object : Binder() {
        override fun onTransact(
            code: Int,
            data: Parcel,
            reply: Parcel?,
            flags: Int,
        ): Boolean {
            if (!LabApp.report("decision", "binder-$name", callers.check())) {
                throw SecurityException()
            }
            if (code == 2) LabApp.sendOwnBroadcast(this@PriceService, 7)
            reply?.writeNoException()
            reply?.writeInt(42)
            return true
        }
    }

    private fun messenger(
        name: String,
        callers: CallerPolicy,
    ): IBinder {
        val handler =
            object : Handler(Looper.getMainLooper()) {
                override fun handleMessage(message: Message) {
                    // Wrong on purpose: this is no Binder thread, so check cannot know the caller.
                    logCheck("handleMessage-$name", callers)
                    val decision = callers.checkUid(message.sendingUid)
                    val isAllowed = LabApp.report("decision", "messenger-$name", decision)
                    message.replyTo.send(Message.obtain(null, if (isAllowed) 42 else 0))
                }
            }
        return Messenger(handler).binder
    }
}

/** The first part of the path is the name of the policy. */
class PriceProvider : ContentProvider() {
    private val folder by lazy { File(context!!.filesDir, "prices").canonicalFile }

    override fun onCreate(): Boolean {
        folder.mkdirs()
        File(folder, "list.txt").writeText("sample price")
        File(context!!.filesDir, "private.txt").writeText("sample secret")
        return true
    }

    private fun checkCaller(uri: Uri) {
        val name = uri.pathSegments.first()
        val decision = callerPolicy(context!!, name).checkUid(Binder.getCallingUid())
        if (!LabApp.report("decision", "provider-$name", decision)) throw SecurityException()
    }

    override fun openFile(
        uri: Uri,
        mode: String,
    ): ParcelFileDescriptor {
        checkCaller(uri)
        val file = File(folder, uri.lastPathSegment ?: throw FileNotFoundException()).canonicalFile
        // The last part can have an encoded slash and two dots.
        if (file.parentFile != folder || mode != "r") throw FileNotFoundException()
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
    }

    override fun query(
        uri: Uri,
        columns: Array<String>?,
        where: String?,
        values: Array<String>?,
        order: String?,
    ): Cursor {
        checkCaller(uri)
        return MatrixCursor(arrayOf("price")).apply { addRow(arrayOf(42)) }
    }

    override fun getType(uri: Uri): String? = null

    override fun insert(
        uri: Uri,
        values: ContentValues?,
    ): Uri? = throw SecurityException()

    override fun delete(
        uri: Uri,
        where: String?,
        values: Array<String>?,
    ) = throw SecurityException()

    override fun update(
        uri: Uri,
        content: ContentValues?,
        where: String?,
        values: Array<String>?,
    ) = throw SecurityException()
}

/** Like a `FileProvider`: not exported, and this app can give access to one address. */
open class FilesProvider : ContentProvider() {
    override fun openFile(
        uri: Uri,
        mode: String,
    ): ParcelFileDescriptor {
        if (mode != "r") throw FileNotFoundException()
        return ParcelFileDescriptor.open(
            File(context!!.filesDir, "private.txt"),
            ParcelFileDescriptor.MODE_READ_ONLY,
        )
    }

    override fun onCreate() = true

    override fun getType(uri: Uri) = "image/png"

    override fun query(
        uri: Uri,
        columns: Array<String>?,
        where: String?,
        values: Array<String>?,
        order: String?,
    ): Cursor? = null

    override fun insert(
        uri: Uri,
        values: ContentValues?,
    ): Uri? = null

    override fun delete(
        uri: Uri,
        where: String?,
        values: Array<String>?,
    ) = 0

    override fun update(
        uri: Uri,
        content: ContentValues?,
        where: String?,
        values: Array<String>?,
    ) = 0
}

/** Only there for its mistake in the manifest. */
class PathProvider : FilesProvider() {
    override fun openFile(
        uri: Uri,
        mode: String,
    ): ParcelFileDescriptor = throw FileNotFoundException()
}

/** Only there for its mistake in the manifest. */
class TypoService : Service() {
    override fun onBind(intent: Intent): IBinder? = null
}
