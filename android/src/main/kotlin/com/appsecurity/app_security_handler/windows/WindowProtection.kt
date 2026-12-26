package com.appsecurity.app_security_handler.windows

import android.annotation.TargetApi
import android.app.Activity
import android.os.Build
import android.view.View
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityNodeProvider

/** A setting of the activity's window that is applied again to a new activity. */
internal abstract class WindowProtection {
    private var activity: Activity? = null
    private var enabled = false

    /** Whether the current window has the protection. */
    var isActive = false
        private set

    /** Returns [isActive] after the change. */
    fun setEnabled(value: Boolean): Boolean {
        enabled = value
        update()
        return isActive
    }

    fun setActivity(newActivity: Activity?) {
        activity = newActivity
        isActive = false
        update()
    }

    private fun update() {
        val target = activity ?: return
        if (enabled != isActive) isActive = apply(target, enabled) && enabled
    }

    /** Returns whether the device supports it. */
    protected abstract fun apply(
        activity: Activity,
        enabled: Boolean,
    ): Boolean
}

/** Hides the windows that other apps draw over this one. Needs Android 12. */
internal class OverlayBlocker(
    private val sdkInt: Int = Build.VERSION.SDK_INT,
) : WindowProtection() {
    override fun apply(
        activity: Activity,
        enabled: Boolean,
    ): Boolean = sdkInt >= Build.VERSION_CODES.S && hideOverlays(activity, enabled)

    @TargetApi(Build.VERSION_CODES.S)
    private fun hideOverlays(
        activity: Activity,
        enabled: Boolean,
    ): Boolean =
        try {
            activity.window.setHideOverlayWindows(enabled)
            true
        } catch (_: SecurityException) {
            // The app removed the permission from its manifest.
            false
        }
}

/**
 * Hides the content from accessibility services.
 *
 * Android 14 still lets real accessibility tools, such as TalkBack, read it.
 * Older versions cannot tell them apart, so all of them see one empty window.
 */
internal class ScreenControlBlocker(
    private val sdkInt: Int = Build.VERSION.SDK_INT,
) : WindowProtection() {
    override fun apply(
        activity: Activity,
        enabled: Boolean,
    ): Boolean {
        val view = activity.window.decorView
        if (sdkInt >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            markSensitive(view, enabled)
        } else {
            // The importance alone is only a hint, which a service can ignore.
            view.accessibilityDelegate = if (enabled) EmptyWindow() else null
            view.importantForAccessibility =
                if (enabled) {
                    View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
                } else {
                    View.IMPORTANT_FOR_ACCESSIBILITY_AUTO
                }
        }
        return true
    }

    @TargetApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun markSensitive(
        view: View,
        enabled: Boolean,
    ) = view.setAccessibilityDataSensitive(
        if (enabled) View.ACCESSIBILITY_DATA_SENSITIVE_YES else View.ACCESSIBILITY_DATA_SENSITIVE_AUTO,
    )
}

/** Describes a view as one node without text or children. */
private class EmptyWindow : View.AccessibilityDelegate() {
    override fun getAccessibilityNodeProvider(host: View): AccessibilityNodeProvider =
        object : AccessibilityNodeProvider() {
            @Suppress("DEPRECATION")
            override fun createAccessibilityNodeInfo(virtualViewId: Int): AccessibilityNodeInfo? =
                if (virtualViewId == HOST_VIEW_ID) AccessibilityNodeInfo.obtain(host) else null
        }
}
