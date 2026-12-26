package com.appsecurity.app_security_handler.windows

import android.app.Activity
import com.appsecurity.app_security_handler.screenshots.ScreenshotBlocker

/** Something that protects what is on the screen, and is applied again to a new activity. */
internal interface ScreenProtection {
    /** Whether the current window has it. */
    val isActive: Boolean

    /** Returns what Dart should answer. */
    fun setEnabled(value: Boolean): Boolean

    fun setActivity(newActivity: Activity?)
}

/** Every screen protection of Android, by the name Dart uses. Register new ones here. */
internal class ScreenProtections {
    private val screenshots = ScreenshotBlocker()
    private val screenControl = ScreenControlBlocker()
    private val obscuredTouches = ObscuredTouchBlocker()
    private val nativeWindows =
        NativeWindowProtection(
            readBlocks = {
                WindowBlocks(
                    screenshots = screenshots.isActive,
                    screenControl = screenControl.isActive,
                    obscuredTouches = obscuredTouches.isActive,
                )
            },
        )

    private val byId =
        linkedMapOf(
            "screenshots" to screenshots,
            "overlays" to OverlayBlocker(),
            "obscuredTouches" to obscuredTouches,
            "screenControl" to screenControl,
            "appSwitcher" to RecentsBlocker(),
            // Last, because it copies what the others did.
            "nativeWindows" to nativeWindows,
        )

    /** False for one that only iOS has. */
    fun setEnabled(
        id: String?,
        enabled: Boolean,
    ): Boolean {
        val answer = byId[id]?.setEnabled(enabled) ?: return false
        nativeWindows.update()
        return answer
    }

    fun isActive(id: String?): Boolean = byId[id]?.isActive == true

    fun setActivity(activity: Activity?) = byId.values.forEach { it.setActivity(activity) }
}
