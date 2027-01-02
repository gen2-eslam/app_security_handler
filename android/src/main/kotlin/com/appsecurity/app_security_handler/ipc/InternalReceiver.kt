package com.appsecurity.app_security_handler.ipc

import android.annotation.TargetApi
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.os.Build

/** Receives broadcasts of this app and of the system, and not those of other apps. */
object InternalReceiver {
    /**
     * Calls [onAllowed] on the main thread with what [policy] allows, and reports the rest to
     * [RejectedRequests]. Give the returned receiver to `unregisterReceiver` at the end.
     *
     * Before Android 13 a receiver is always open to other apps, so there [permission] protects
     * it. It must be a permission of this app with the level `signature`, that the app also
     * uses. AndroidX Core adds the default one to the manifest. Throws an
     * [IllegalStateException] if it is missing, because the receiver would be open.
     */
    @JvmStatic
    @JvmOverloads
    fun register(
        context: Context,
        filter: IntentFilter,
        policy: IntentPolicy,
        permission: String = "${context.packageName}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
        onAllowed: (Intent) -> Unit,
    ): BroadcastReceiver {
        val receiver =
            object : BroadcastReceiver() {
                override fun onReceive(
                    context: Context,
                    intent: Intent,
                ) {
                    val decision = policy.check(context, intent)
                    if (decision.isAllowed) onAllowed(intent) else RejectedRequests.report(decision)
                }
            }
        register(context, receiver, filter, permission, Build.VERSION.SDK_INT)
        return receiver
    }

    internal fun register(
        context: Context,
        receiver: BroadcastReceiver,
        filter: IntentFilter,
        permission: String,
        sdkInt: Int,
    ) {
        if (sdkInt >= Build.VERSION_CODES.TIRAMISU) {
            registerNotExported(context, receiver, filter)
            return
        }
        check(isOwnSignaturePermission(context, permission)) {
            "The receiver needs a permission of this app with the level signature."
        }
        context.registerReceiver(receiver, filter, permission, null)
    }

    @TargetApi(Build.VERSION_CODES.TIRAMISU)
    private fun registerNotExported(
        context: Context,
        receiver: BroadcastReceiver,
        filter: IntentFilter,
    ) {
        context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
    }

    private fun isOwnSignaturePermission(
        context: Context,
        permission: String,
    ): Boolean =
        try {
            val info = context.packageManager.getPermissionInfo(permission, 0)
            // Another app could have defined the same name first.
            info.packageName == context.packageName &&
                info.protection == PermissionInfo.PROTECTION_SIGNATURE &&
                context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }
}
