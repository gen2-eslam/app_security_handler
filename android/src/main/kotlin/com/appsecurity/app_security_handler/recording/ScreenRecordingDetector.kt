package com.appsecurity.app_security_handler.recording

import android.annotation.TargetApi
import android.app.Activity
import android.os.Build
import android.view.WindowManager.SCREEN_RECORDING_STATE_VISIBLE
import java.util.function.Consumer

internal enum class ScreenRecordingStatus(val wireName: String) {
    RECORDING("recording"),
    NOT_RECORDING("notRecording"),

    /** This Android version cannot report screen recording. */
    UNSUPPORTED("unsupported"),
}

/**
 * Reports whether the app is visible in a screen recording. Needs Android 15.
 *
 * The callback is only registered while someone listens.
 */
internal class ScreenRecordingDetector(
    private val sdkInt: Int = Build.VERSION.SDK_INT,
) {
    private var activity: Activity? = null
    private var onStatus: ((ScreenRecordingStatus) -> Unit)? = null
    private var onError: ((RuntimeException) -> Unit)? = null
    private var unregister: (() -> Unit)? = null

    /** Calls back on the main thread. [onError] means detection is not running. */
    fun start(
        onStatus: (ScreenRecordingStatus) -> Unit,
        onError: (RuntimeException) -> Unit,
    ) {
        stop()
        this.onStatus = onStatus
        this.onError = onError
        if (sdkInt >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            update()
        } else {
            onStatus(ScreenRecordingStatus.UNSUPPORTED)
        }
    }

    fun stop() {
        onStatus = null
        onError = null
        update()
    }

    fun setActivity(newActivity: Activity?) {
        activity = newActivity
        update()
    }

    /** Registers when there is both a listener and an activity. */
    private fun update() {
        unregister?.invoke()
        unregister = null
        val target = activity ?: return
        if (onStatus == null || sdkInt < Build.VERSION_CODES.VANILLA_ICE_CREAM) return
        try {
            unregister = register(target)
        } catch (error: RuntimeException) {
            // For example, the app removed the permission from its manifest.
            onError?.invoke(error)
        }
    }

    @TargetApi(Build.VERSION_CODES.VANILLA_ICE_CREAM)
    private fun register(target: Activity): () -> Unit {
        val windowManager = target.windowManager
        val callback = Consumer<Int> { report(it) }
        // The callback only hears changes. The current state is the return value.
        report(windowManager.addScreenRecordingCallback(target.mainExecutor, callback))
        return { windowManager.removeScreenRecordingCallback(callback) }
    }

    private fun report(state: Int) {
        onStatus?.invoke(
            if (state == SCREEN_RECORDING_STATE_VISIBLE) {
                ScreenRecordingStatus.RECORDING
            } else {
                ScreenRecordingStatus.NOT_RECORDING
            },
        )
    }
}
