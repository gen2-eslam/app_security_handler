package com.appsecurity.app_security_handler.screenshots

import android.app.Activity
import android.view.WindowManager.LayoutParams.FLAG_SECURE
import com.appsecurity.app_security_handler.windows.ScreenProtection

/** Blocks screenshots and screen recording with `FLAG_SECURE`. */
internal class ScreenshotBlocker : ScreenProtection {
    private var activity: Activity? = null
    private var enabled = false

    /** False when the app set the flag itself, so it is not ours to clear. */
    private var addedFlag = false

    /** Whether the current window is blocked, by this class or by the app itself. */
    override val isActive: Boolean
        get() = (activity?.window?.attributes?.flags ?: 0) and FLAG_SECURE != 0

    /** Always true, because every Android version has it. */
    override fun setEnabled(value: Boolean): Boolean {
        enabled = value
        update()
        return true
    }

    /** A recreated activity has a new window, so the flag is added again. */
    override fun setActivity(newActivity: Activity?) {
        activity = newActivity
        addedFlag = false
        update()
    }

    private fun update() {
        val window = activity?.window ?: return
        if (enabled && window.attributes.flags and FLAG_SECURE == 0) {
            window.addFlags(FLAG_SECURE)
            addedFlag = true
        } else if (!enabled && addedFlag) {
            window.clearFlags(FLAG_SECURE)
            addedFlag = false
        }
    }
}
