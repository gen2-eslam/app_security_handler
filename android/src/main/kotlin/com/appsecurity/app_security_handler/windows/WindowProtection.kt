package com.appsecurity.app_security_handler.windows

import android.annotation.TargetApi
import android.app.Activity
import android.os.Build
import android.view.View
import android.view.ViewGroup
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityNodeProvider

/** A setting of the activity's window that is applied again to a new activity. */
internal abstract class WindowProtection : ScreenProtection {
    private var activity: Activity? = null
    private var enabled = false

    final override var isActive = false
        private set

    /** Returns [isActive] after the change. */
    override fun setEnabled(value: Boolean): Boolean {
        enabled = value
        update()
        return isActive
    }

    override fun setActivity(newActivity: Activity?) {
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
 * Android 14 still lets services read it that call themselves accessibility tools, such as
 * TalkBack. Nobody checks that name outside the stores.
 * Older versions cannot tell them apart, so all of them see one empty window.
 */
internal class ScreenControlBlocker(
    private val sdkInt: Int = Build.VERSION.SDK_INT,
) : WindowProtection() {
    override fun apply(
        activity: Activity,
        enabled: Boolean,
    ): Boolean {
        hideFromServices(activity.window.decorView, enabled, sdkInt)
        return true
    }
}

internal fun hideFromServices(
    view: View,
    enabled: Boolean,
    sdkInt: Int,
) {
    if (sdkInt >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
        markSensitive(view, enabled)
        return
    }
    // The importance alone is only a hint, which a service can ignore.
    view.accessibilityDelegate = if (enabled) EmptyWindow() else null
    view.importantForAccessibility =
        if (enabled) {
            View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        } else {
            View.IMPORTANT_FOR_ACCESSIBILITY_AUTO
        }
}

@TargetApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
private fun markSensitive(
    view: View,
    enabled: Boolean,
) = view.setAccessibilityDataSensitive(
    when {
        enabled -> View.ACCESSIBILITY_DATA_SENSITIVE_YES
        view.filterTouchesWhenObscured -> View.ACCESSIBILITY_DATA_SENSITIVE_NO
        else -> View.ACCESSIBILITY_DATA_SENSITIVE_AUTO
    },
)

/**
 * Since Android 14, a view that ignores such touches is also hidden from accessibility
 * services, unless it says otherwise. Only [hideFromServices] should do that.
 */
internal fun ignoreObscuredTouches(
    view: View,
    enabled: Boolean,
    sdkInt: Int,
) {
    val isHidden = sdkInt >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE && isSensitive(view)
    view.filterTouchesWhenObscured = enabled
    if (sdkInt >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE && !isHidden) markSensitive(view, false)
}

@TargetApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
private fun isSensitive(view: View) = view.isAccessibilityDataSensitive

/** Ignores touches that went through a window of another app. */
internal class ObscuredTouchBlocker(
    private val sdkInt: Int = Build.VERSION.SDK_INT,
) : WindowProtection() {
    override fun apply(
        activity: Activity,
        enabled: Boolean,
    ): Boolean {
        ignoreObscuredTouches(activity.window.decorView, enabled, sdkInt)
        return true
    }
}

/** Leaves the app's picture out of the list of recent apps. Needs Android 13. */
internal class RecentsBlocker(
    private val sdkInt: Int = Build.VERSION.SDK_INT,
) : WindowProtection() {
    override fun apply(
        activity: Activity,
        enabled: Boolean,
    ): Boolean {
        if (sdkInt < Build.VERSION_CODES.TIRAMISU) return false
        setPicture(activity, !enabled)
        return true
    }

    @TargetApi(Build.VERSION_CODES.TIRAMISU)
    private fun setPicture(
        activity: Activity,
        enabled: Boolean,
    ) = activity.setRecentsScreenshotEnabled(enabled)
}

/** Describes a view as one node without text or children, and keeps their events back. */
private class EmptyWindow : View.AccessibilityDelegate() {
    // Flutter sends what the user types in an event, which needs no node.
    override fun onRequestSendAccessibilityEvent(
        host: ViewGroup,
        child: View,
        event: AccessibilityEvent,
    ): Boolean = false

    // Otherwise the event of a new window lists the text of its views.
    override fun dispatchPopulateAccessibilityEvent(
        host: View,
        event: AccessibilityEvent,
    ): Boolean = true

    override fun getAccessibilityNodeProvider(host: View): AccessibilityNodeProvider =
        object : AccessibilityNodeProvider() {
            @Suppress("DEPRECATION")
            override fun createAccessibilityNodeInfo(virtualViewId: Int): AccessibilityNodeInfo? =
                if (virtualViewId == HOST_VIEW_ID) AccessibilityNodeInfo.obtain(host) else null
        }
}
