package com.appsecurity.lab.target

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.util.Log
import com.appsecurity.app_security_handler.ipc.ExtraRule
import com.appsecurity.app_security_handler.ipc.IntentPolicy
import com.appsecurity.app_security_handler.ipc.InternalReceiver
import com.appsecurity.app_security_handler.ipc.RejectedRequests
import com.appsecurity.app_security_handler.ipc.RequestDecision
import org.json.JSONArray
import org.json.JSONObject

const val COMPANION = "com.appsecurity.lab.companion"
const val SYNCED = "com.appsecurity.lab.SYNCED"

/** One line for the runner. All the data of this lab is made up. */
fun log(
    event: String,
    vararg values: Pair<String, Any>,
) {
    val line = JSONObject(mapOf("from" to "protected", "event" to event, *values))
    Log.i("AshLab", "LAB $line")
}

fun log(
    event: String,
    entry: String,
    decision: RequestDecision,
) = log(
    event,
    "entry" to entry,
    "allowed" to decision.isAllowed,
    "reasons" to JSONArray(decision.toReasonNames()),
)

/** The names are internal, so read them from the text that is made for logs. */
private fun RequestDecision.toReasonNames(): List<String> =
    if (isAllowed) emptyList() else toString().substringAfter(": ").removeSuffix(")").split(", ")

class LabApp : Application() {
    override fun onCreate() {
        super.onCreate()
        InternalReceiver.register(
            this,
            IntentFilter(SYNCED),
            IntentPolicy(
                actions = setOf(SYNCED),
                extras = mapOf("count" to ExtraRule.int(0..1000, required = true)),
            ),
        ) { log("broadcast", "entry" to "internal", "count" to it.getIntExtra("count", -1)) }

        // Open on purpose. It proves that a broadcast that the other one misses was delivered.
        val open =
            object : BroadcastReceiver() {
                override fun onReceive(
                    context: Context,
                    intent: Intent,
                ) = log("broadcast", "entry" to "open", "count" to intent.getIntExtra("count", -1))
            }
        registerReceiver(open, IntentFilter(SYNCED), Context.RECEIVER_EXPORTED)
    }

    companion object {
        fun sendOwnBroadcast(
            context: Context,
            count: Int,
        ) = context.sendBroadcast(
            Intent(SYNCED).setPackage(context.packageName).putExtra("count", count),
        )

        fun report(
            event: String,
            entry: String,
            decision: RequestDecision,
        ): Boolean {
            log(event, entry, decision)
            RejectedRequests.report(decision)
            return decision.isAllowed
        }
    }
}
