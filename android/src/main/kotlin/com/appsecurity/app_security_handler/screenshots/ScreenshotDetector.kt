package com.appsecurity.app_security_handler.screenshots

import android.annotation.TargetApi
import android.app.Activity
import android.os.Build

internal enum class ScreenshotEvent(val wireName: String) {
    TAKEN("taken"),

    /** This Android version cannot report screenshots. */
    UNSUPPORTED("unsupported"),
}

/**
 * Reports screenshots of the attached activity. Needs Android 14.
 *
 * Android shows the user a message when an app detects a screenshot, so the
 * callback is only registered while someone listens.
 */
internal class ScreenshotDetector(
    private val sdkInt: Int = Build.VERSION.SDK_INT,
) {
    private var activity: Activity? = null
    private var onEvent: ((ScreenshotEvent) -> Unit)? = null
    private var onError: ((RuntimeException) -> Unit)? = null
    private var unregister: (() -> Unit)? = null

    /** Calls back on the main thread. [onError] means detection is not running. */
    fun start(
        onEvent: (ScreenshotEvent) -> Unit,
        onError: (RuntimeException) -> Unit,
    ) {
        stop()
        this.onEvent = onEvent
        this.onError = onError
        if (sdkInt >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            update()
        } else {
            onEvent(ScreenshotEvent.UNSUPPORTED)
        }
    }

    fun stop() {
        onEvent = null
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
        if (onEvent == null || sdkInt < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return
        try {
            unregister = register(target)
        } catch (error: RuntimeException) {
            // For example, the app removed the permission from its manifest.
            onError?.invoke(error)
        }
    }

    @TargetApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun register(target: Activity): () -> Unit {
        val callback = Activity.ScreenCaptureCallback { onEvent?.invoke(ScreenshotEvent.TAKEN) }
        target.registerScreenCaptureCallback(target.mainExecutor, callback)
        return { target.unregisterScreenCaptureCallback(callback) }
    }
}
