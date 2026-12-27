package com.appsecurity.app_security_handler.calls

import android.annotation.TargetApi
import android.media.AudioManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import java.util.concurrent.Executor

internal enum class CallState(val wireName: String) {
    STARTED("started"),
    ONGOING("ongoing"),
    STOPPED("stopped"),
}

/**
 * Follows phone and internet calls through the audio mode, which needs no
 * permission.
 *
 * Android 12 announces changes. Older versions are asked every second.
 */
internal class OngoingCallDetector(
    private val audioManager: AudioManager,
    private val sdkInt: Int = Build.VERSION.SDK_INT,
) {
    private val handler by lazy { Handler(Looper.getMainLooper()) }
    private var stopWatching: (() -> Unit)? = null
    private var inCall = false

    /** Calls back on the main thread. Says nothing until there is a call. */
    fun start(onState: (CallState) -> Unit) {
        stop()
        inCall = isCall(audioManager.mode)
        if (inCall) onState(CallState.ONGOING)
        val report = { mode: Int ->
            val now = isCall(mode)
            if (now != inCall) {
                inCall = now
                onState(if (now) CallState.STARTED else CallState.STOPPED)
            }
        }
        stopWatching = if (sdkInt >= Build.VERSION_CODES.S) listen(report) else poll(report)
    }

    fun stop() {
        stopWatching?.invoke()
        stopWatching = null
    }

    @TargetApi(Build.VERSION_CODES.S)
    private fun listen(report: (Int) -> Unit): () -> Unit {
        var active = true
        val listener = AudioManager.OnModeChangedListener { if (active) report(it) }
        audioManager.addOnModeChangedListener(Executor { handler.post(it) }, listener)
        return {
            active = false
            audioManager.removeOnModeChangedListener(listener)
        }
    }

    private fun poll(report: (Int) -> Unit): () -> Unit {
        val task =
            object : Runnable {
                override fun run() {
                    report(audioManager.mode)
                    handler.postDelayed(this, POLL_MILLIS)
                }
            }
        handler.postDelayed(task, POLL_MILLIS)
        return { handler.removeCallbacks(task) }
    }

    private fun isCall(mode: Int) = mode in CALL_MODES

    private companion object {
        val CALL_MODES =
            setOf(
                AudioManager.MODE_IN_CALL, AudioManager.MODE_IN_COMMUNICATION,
                // The sound of the call goes to another device. Since Android 13.
                AudioManager.MODE_CALL_REDIRECT, AudioManager.MODE_COMMUNICATION_REDIRECT,
            )
        const val POLL_MILLIS = 1000L
    }
}
