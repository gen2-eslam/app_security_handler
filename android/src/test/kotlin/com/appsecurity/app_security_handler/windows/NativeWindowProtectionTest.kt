package com.appsecurity.app_security_handler.windows

import android.app.Activity
import android.content.Context
import android.view.View
import android.view.ViewTreeObserver
import android.view.Window
import android.view.WindowManager
import android.view.WindowManager.LayoutParams.FLAG_SECURE
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyInt
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

internal class NativeWindowProtectionTest {
    private val manager = mock(WindowManager::class.java)
    private val context =
        mock(Context::class.java).also {
            `when`(it.getSystemService(WindowManager::class.java)).thenReturn(manager)
        }
    private val main = view()
    private val window = mock(Window::class.java).also { `when`(it.decorView).thenReturn(main) }
    private val activity =
        mock(Activity::class.java).also { `when`(it.window).thenReturn(window) }
    private var blocks = WindowBlocks()

    private fun view(flags: Int = 0): View {
        val params = mock(WindowManager.LayoutParams::class.java).also { it.flags = flags }
        val observer = mock(ViewTreeObserver::class.java)
        return mock(View::class.java).also {
            `when`(it.layoutParams).thenReturn(params)
            `when`(it.viewTreeObserver).thenReturn(observer)
            `when`(it.context).thenReturn(context)
        }
    }

    private fun flags(view: View) = (view.layoutParams as WindowManager.LayoutParams).flags

    @Test
    fun `a dialog follows the blocks of the activity`() {
        val dialog = view(flags = 1).also(::followAndroid14)
        val protection = NativeWindowProtection({ blocks }, 34) { listOf(main, dialog) }
        assertFalse(protection.setEnabled(true))
        blocks = WindowBlocks(screenshots = true, screenControl = true, obscuredTouches = true)
        protection.setActivity(activity)
        assertTrue(protection.isActive)
        assertEquals(1 or FLAG_SECURE, flags(dialog))
        verify(manager).updateViewLayout(dialog, dialog.layoutParams)
        verify(dialog).setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
        verify(dialog).filterTouchesWhenObscured = true
        // The activity has its own blockers.
        verify(main, never()).setAccessibilityDataSensitive(anyInt())

        assertFalse(protection.setEnabled(false))
        assertEquals(1, flags(dialog))
        verify(dialog).setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_AUTO)
        verify(dialog).filterTouchesWhenObscured = false
    }

    @Test
    fun `a dialog that only ignores touches stays readable since Android 14`() {
        val dialog = view().also(::followAndroid14)
        val protection = NativeWindowProtection({ blocks }, 34) { listOf(main, dialog) }
        blocks = WindowBlocks(obscuredTouches = true)
        protection.setActivity(activity)
        protection.setEnabled(true)
        assertTrue(dialog.filterTouchesWhenObscured)
        assertFalse(dialog.isAccessibilityDataSensitive)
        blocks = WindowBlocks(screenControl = true, obscuredTouches = true)
        protection.update()
        assertTrue(dialog.isAccessibilityDataSensitive)
    }

    @Test
    fun `a dialog that protects itself is left alone`() {
        val dialog = view(flags = FLAG_SECURE)
        val protection = NativeWindowProtection({ blocks }, 34) { listOf(main, dialog) }
        protection.setActivity(activity)
        protection.setEnabled(true)
        blocks = WindowBlocks(screenshots = true)
        protection.update()
        blocks = WindowBlocks()
        protection.update()
        assertEquals(FLAG_SECURE, flags(dialog))
        verify(manager, never()).updateViewLayout(any(), any())
    }

    @Test
    fun `nothing happens without Android 10`() {
        blocks = WindowBlocks(screenshots = true)
        val protection = NativeWindowProtection({ blocks }, 28) { error("must not look") }
        protection.setActivity(activity)
        assertFalse(protection.setEnabled(true))
    }
}
