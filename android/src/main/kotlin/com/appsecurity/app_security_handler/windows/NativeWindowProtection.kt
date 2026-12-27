package com.appsecurity.app_security_handler.windows

import android.annotation.TargetApi
import android.app.Activity
import android.os.Build
import android.view.View
import android.view.ViewTreeObserver
import android.view.WindowManager
import android.view.WindowManager.LayoutParams.FLAG_SECURE
import android.view.inspector.WindowInspector
import java.util.WeakHashMap

/** What the Flutter activity is protected against now. */
internal data class WindowBlocks(
    val screenshots: Boolean = false,
    val screenControl: Boolean = false,
    val obscuredTouches: Boolean = false,
)

/**
 * Gives the other windows of the app, such as native dialogs, the protection of
 * the Flutter activity.
 *
 * Android does not announce new windows. A dialog takes the focus from the window
 * below it, so that is when this looks for new ones. Overlays need nothing here:
 * Android hides them while any visible window asks for it.
 */
internal class NativeWindowProtection(
    private val readBlocks: () -> WindowBlocks,
    private val sdkInt: Int = Build.VERSION.SDK_INT,
    private val readWindows: () -> List<View> = ::allWindows,
) : ScreenProtection {
    private var activity: Activity? = null
    private var enabled = false

    /** The windows this class changed, with what it added to each. */
    private val changed = WeakHashMap<View, WindowBlocks>()
    private val watched = WeakHashMap<View, Unit>()

    /** One for all windows: a listener that knows its window would keep it in memory. */
    private val onFocusChange =
        ViewTreeObserver.OnWindowFocusChangeListener {
            // After the new window was added.
            activity?.window?.decorView?.post(::update)
        }

    override val isActive get() = enabled && activity != null && sdkInt >= Build.VERSION_CODES.Q

    override fun setEnabled(value: Boolean): Boolean {
        enabled = value
        update()
        return isActive
    }

    override fun setActivity(newActivity: Activity?) {
        activity = newActivity
        update()
    }

    /** Also call it after a block of the activity was turned on or off. */
    fun update() {
        if (sdkInt < Build.VERSION_CODES.Q) return
        val main = activity?.window?.decorView
        if (!isActive || main == null) {
            watched.keys.forEach {
                it.viewTreeObserver.removeOnWindowFocusChangeListener(onFocusChange)
            }
            watched.clear()
            changed.keys.toList().forEach { apply(it, WindowBlocks()) }
            changed.clear()
            return
        }
        watch(main)
        val blocks = readBlocks()
        for (window in readWindows()) {
            if (window === main) continue
            watch(window)
            apply(window, blocks)
        }
    }

    private fun watch(view: View) {
        if (view in watched) return
        view.viewTreeObserver.addOnWindowFocusChangeListener(onFocusChange)
        watched[view] = Unit
    }

    private fun apply(
        view: View,
        wanted: WindowBlocks,
    ) {
        val before = changed[view] ?: WindowBlocks()
        val added =
            WindowBlocks(
                screenshots = setSecure(view, wanted.screenshots, before.screenshots),
                screenControl = wanted.screenControl,
                obscuredTouches = wanted.obscuredTouches,
            )
        if (added.screenControl != before.screenControl) {
            hideFromServices(view, added.screenControl, sdkInt)
        }
        if (added.obscuredTouches != before.obscuredTouches) {
            ignoreObscuredTouches(view, added.obscuredTouches, sdkInt)
        }
        changed[view] = added
    }

    /** Returns whether the flag is there because of this class. */
    private fun setSecure(
        view: View,
        wanted: Boolean,
        isOurs: Boolean,
    ): Boolean {
        val params = view.layoutParams as? WindowManager.LayoutParams ?: return false
        val isSecure = params.flags and FLAG_SECURE != 0
        // The app set the flag itself, or it is already as wanted.
        if (wanted == isSecure || (!wanted && !isOurs)) return isOurs && isSecure
        params.flags = if (wanted) params.flags or FLAG_SECURE else params.flags and FLAG_SECURE.inv()
        return try {
            view.context.getSystemService(WindowManager::class.java).updateViewLayout(view, params)
            wanted
        } catch (_: IllegalArgumentException) {
            // The window was closed in the meantime.
            false
        }
    }
}

@TargetApi(Build.VERSION_CODES.Q)
private fun allWindows(): List<View> = WindowInspector.getGlobalWindowViews()
