package com.appsecurity.app_security_handler.screenshots

import android.app.Activity
import android.view.Window
import android.view.WindowManager
import android.view.WindowManager.LayoutParams.FLAG_SECURE
import org.mockito.ArgumentMatchers.anyInt
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import kotlin.test.Test

internal class ScreenshotBlockerTest {
    private val blocker = ScreenshotBlocker()

    private fun window(flags: Int = 0): Pair<Activity, Window> {
        val window = mock(Window::class.java)
        val attributes = mock(WindowManager.LayoutParams::class.java)
        attributes.flags = flags
        `when`(window.attributes).thenReturn(attributes)
        val activity = mock(Activity::class.java)
        `when`(activity.window).thenReturn(window)
        return activity to window
    }

    @Test
    fun `adds and clears the flag`() {
        val (activity, window) = window()
        blocker.setActivity(activity)
        verify(window, never()).addFlags(anyInt())
        blocker.setEnabled(true)
        verify(window).addFlags(FLAG_SECURE)
        blocker.setEnabled(false)
        verify(window).clearFlags(FLAG_SECURE)
    }

    @Test
    fun `adds the flag again to a recreated activity`() {
        blocker.setEnabled(true)
        blocker.setActivity(window().first)
        blocker.setActivity(null)
        val (recreated, window) = window()
        blocker.setActivity(recreated)
        verify(window).addFlags(FLAG_SECURE)
    }

    @Test
    fun `keeps a flag that the app set itself`() {
        val (activity, window) = window(flags = FLAG_SECURE)
        blocker.setActivity(activity)
        blocker.setEnabled(true)
        blocker.setEnabled(false)
        verify(window, never()).clearFlags(anyInt())
    }
}
