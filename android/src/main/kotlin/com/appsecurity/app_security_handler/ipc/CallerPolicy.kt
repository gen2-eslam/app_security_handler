package com.appsecurity.app_security_handler.ipc

import android.content.Context
import android.content.pm.PackageManager
import android.os.Binder
import android.os.Process
import java.util.Base64

/**
 * Another app that may call this one: its name, and the SHA-256 hashes of its certificate in
 * base64, as in `androidCertificateHashes`. A name alone proves nothing.
 */
class TrustedCaller(
    internal val packageName: String,
    vararg certificateHashes: String,
) {
    internal val certificates: List<ByteArray> =
        certificateHashes.map { hash ->
            // Throws an IllegalArgumentException too.
            Base64.getDecoder().decode(hash).also {
                require(it.size == 32) { "Not the base64 of a SHA-256 hash." }
            }
        }

    init {
        require(certificates.isNotEmpty()) { "The certificate of the app is needed." }
    }
}

/**
 * Checks which app calls a service or a provider of this app. It asks Android for the UID and
 * never uses a name that the caller sent. The app itself is always allowed.
 *
 * It is not automatic: call it first in every method that other apps can call. If all callers
 * have your own certificate, a permission of the level `signature` is simpler and stronger.
 */
class CallerPolicy internal constructor(
    private val callers: List<TrustedCaller>,
    private val ownUid: Int,
    private val packagesOf: (Int) -> List<String>,
    private val isSignedWith: (String, ByteArray) -> Boolean,
    private val readCallingUid: () -> Int,
    private val isCalledFromHere: () -> Boolean,
) {
    constructor(context: Context, callers: List<TrustedCaller>) : this(
        callers,
        Process.myUid(),
        { uid -> context.packageManager.getPackagesForUid(uid).orEmpty().toList() },
        { name, hash ->
            // Also knows the earlier certificates of an app that changed its key. Always false
            // for an app with several signers.
            context.packageManager
                .hasSigningCertificate(name, hash, PackageManager.CERT_INPUT_SHA256)
        },
        Binder::getCallingUidOrThrow,
        { Binder.getCallingPid() == Process.myPid() },
    )

    /**
     * Checks who sent the Binder call that this thread runs. Call it on that thread, and before
     * `Binder.clearCallingIdentity()`.
     *
     * It is `CALLER_UNKNOWN` on any other thread, also for a call from this process.
     */
    fun check(): RequestDecision =
        try {
            val uid = readCallingUid()
            // On a thread with a Looper, such as the main thread, Android names this process
            // and does not throw. Then nobody knows who asked.
            if (uid == ownUid && isCalledFromHere()) {
                rejected(RejectionReason.CALLER_UNKNOWN)
            } else {
                checkUid(uid)
            }
        } catch (_: IllegalStateException) {
            rejected(RejectionReason.CALLER_UNKNOWN)
        }

    /**
     * Checks a UID that Android gave, such as `Message.sendingUid`, or `Binder.getCallingUid()`
     * that was read before the work moved to another thread. Never one from the request.
     */
    fun checkUid(uid: Int): RequestDecision {
        if (uid == ownUid) return RequestDecision(RequestKind.CALLER, emptySet())
        if (uid < 0) return rejected(RejectionReason.CALLER_UNKNOWN)
        return try {
            val packages = packagesOf(uid)
            when {
                packages.isEmpty() -> rejected(RejectionReason.CALLER_UNKNOWN)
                // Apps can share a UID, and then Android does not say which one calls.
                packages.all(::isTrusted) -> RequestDecision(RequestKind.CALLER, emptySet())
                else -> rejected(RejectionReason.CALLER)
            }
        } catch (_: RuntimeException) {
            // Such as for an app of another user of the device.
            rejected(RejectionReason.CALLER_UNKNOWN)
        }
    }

    private fun isTrusted(packageName: String): Boolean =
        callers.any { caller ->
            caller.packageName == packageName &&
                caller.certificates.any { isSignedWith(packageName, it) }
        }

    private fun rejected(reason: RejectionReason) =
        RequestDecision(RequestKind.CALLER, setOf(reason))
}
