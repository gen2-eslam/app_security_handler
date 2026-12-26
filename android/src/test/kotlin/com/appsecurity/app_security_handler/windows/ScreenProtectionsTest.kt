package com.appsecurity.app_security_handler.windows

import android.app.Activity
import android.view.View
import android.view.Window
import android.view.WindowManager
import android.view.WindowManager.LayoutParams.FLAG_SECURE
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

internal class ScreenProtectionsTest {
    private val view = mock(View::class.java)
    private val window =
        mock(Window::class.java).also {
            `when`(it.decorView).thenReturn(view)
            `when`(it.attributes).thenReturn(WindowManager.LayoutParams())
        }
    private val activity = mock(Activity::class.java).also { `when`(it.window).thenReturn(window) }

    @Test
    fun `finds each protection by the name Dart uses`() {
        val protections = ScreenProtections()
        assertTrue(protections.setEnabled("screenshots", true))
        assertFalse(protections.isActive("obscuredTouches"))
        protections.setEnabled("obscuredTouches", true)
        protections.setActivity(activity)
        verify(window).addFlags(FLAG_SECURE)
        verify(view).filterTouchesWhenObscured = true
        assertTrue(protections.isActive("obscuredTouches"))

        assertFalse(protections.setEnabled("obscuredTouches", false))
        verify(view).filterTouchesWhenObscured = false
        verify(window, times(1)).addFlags(FLAG_SECURE)
    }

    @Test
    fun `is false for what only iOS has`() {
        val protections = ScreenProtections()
        for (id in listOf("screenRecording", "thirdPartyKeyboards", "iosScreenshots", null)) {
            assertFalse(protections.setEnabled(id, true))
            assertFalse(protections.isActive(id))
        }
    }
}
