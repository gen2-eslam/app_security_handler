package com.appsecurity.app_security_handler.windows

import android.app.Activity
import android.view.View
import android.view.ViewGroup
import android.view.Window
import android.view.accessibility.AccessibilityEvent
import org.mockito.ArgumentCaptor
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyBoolean
import org.mockito.ArgumentMatchers.anyInt
import org.mockito.Mockito.doThrow
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Follows the rules of Android 14 for a window. */
internal fun followAndroid14(view: View) {
    var explicit = View.ACCESSIBILITY_DATA_SENSITIVE_AUTO
    var filters = false
    `when`(view.setAccessibilityDataSensitive(anyInt())).thenAnswer {
        explicit = it.getArgument(0)
        null
    }
    `when`(view.setFilterTouchesWhenObscured(anyBoolean())).thenAnswer {
        filters = it.getArgument(0)
        null
    }
    `when`(view.filterTouchesWhenObscured).thenAnswer { filters }
    `when`(view.isAccessibilityDataSensitive).thenAnswer {
        when (explicit) {
            View.ACCESSIBILITY_DATA_SENSITIVE_YES -> true
            View.ACCESSIBILITY_DATA_SENSITIVE_NO -> false
            else -> filters
        }
    }
}

internal class WindowProtectionTest {
    private val view = mock(View::class.java)
    private val window = mock(Window::class.java).also { `when`(it.decorView).thenReturn(view) }
    private val activity =
        mock(Activity::class.java).also { `when`(it.window).thenReturn(window) }

    @Test
    fun `overlays are hidden again for a new activity`() {
        val blocker = OverlayBlocker(sdkInt = 34)
        assertFalse(blocker.setEnabled(true))
        blocker.setActivity(activity)
        assertTrue(blocker.isActive)
        verify(window).setHideOverlayWindows(true)
        blocker.setActivity(null)
        assertFalse(blocker.isActive)
        blocker.setActivity(activity)
        assertFalse(blocker.setEnabled(false))
        verify(window).setHideOverlayWindows(false)
    }

    @Test
    fun `overlays stay without Android 12 or the permission`() {
        val old = OverlayBlocker(sdkInt = 30).apply { setActivity(activity) }
        assertFalse(old.setEnabled(true))
        verify(window, never()).setHideOverlayWindows(true)

        doThrow(SecurityException()).`when`(window).setHideOverlayWindows(true)
        val refused = OverlayBlocker(sdkInt = 34).apply { setActivity(activity) }
        assertFalse(refused.setEnabled(true))
    }

    @Test
    fun `content is hidden from accessibility services`() {
        val old = ScreenControlBlocker(sdkInt = 33).apply { setActivity(activity) }
        assertTrue(old.setEnabled(true))
        verify(view).importantForAccessibility =
            View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        verify(view).accessibilityDelegate = any(View.AccessibilityDelegate::class.java)
        assertFalse(old.setEnabled(false))
        verify(view).accessibilityDelegate = null
        verify(view).importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_AUTO

        val new = ScreenControlBlocker(sdkInt = 34).apply { setActivity(activity) }
        assertTrue(new.setEnabled(true))
        verify(view).setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
    }

    @Test
    fun `events do not carry the content past the block`() {
        ScreenControlBlocker(sdkInt = 33).apply { setActivity(activity) }.setEnabled(true)
        val captor = ArgumentCaptor.forClass(View.AccessibilityDelegate::class.java)
        verify(view).accessibilityDelegate = captor.capture()
        val delegate = captor.value
        val event = mock(AccessibilityEvent::class.java)
        assertFalse(
            delegate.onRequestSendAccessibilityEvent(mock(ViewGroup::class.java), view, event),
        )
        assertTrue(delegate.dispatchPopulateAccessibilityEvent(view, event))
        // The stubs of these tests also answer false, so look for the method itself.
        assertTrue(
            delegate.javaClass.declaredMethods.any { it.name == "onRequestSendAccessibilityEvent" },
        )
    }

    @Test
    fun `touches through other windows are ignored`() {
        val blocker = ObscuredTouchBlocker(sdkInt = 33).apply { setActivity(activity) }
        assertTrue(blocker.setEnabled(true))
        verify(view).filterTouchesWhenObscured = true
        assertFalse(blocker.setEnabled(false))
        verify(view).filterTouchesWhenObscured = false
        verify(view, never()).setAccessibilityDataSensitive(anyInt())
    }

    @Test
    fun `only the block of screen control hides the content since Android 14`() {
        followAndroid14(view)
        val touches = ObscuredTouchBlocker(sdkInt = 34).apply { setActivity(activity) }
        val control = ScreenControlBlocker(sdkInt = 34).apply { setActivity(activity) }
        val steps =
            listOf<Pair<WindowProtection, Boolean>>(
                touches to true, control to true, touches to false, touches to true,
                control to false, touches to false, control to true, control to false,
            )
        for ((protection, value) in steps) {
            protection.setEnabled(value)
            assertEquals(control.isActive, view.isAccessibilityDataSensitive)
            assertEquals(touches.isActive, view.filterTouchesWhenObscured)
        }
    }

    @Test
    fun `the recent apps show no picture from Android 13`() {
        val old = RecentsBlocker(sdkInt = 32).apply { setActivity(activity) }
        assertFalse(old.setEnabled(true))
        verify(activity, never()).setRecentsScreenshotEnabled(false)
        val new = RecentsBlocker(sdkInt = 33).apply { setActivity(activity) }
        assertTrue(new.setEnabled(true))
        verify(activity).setRecentsScreenshotEnabled(false)
    }
}
