package com.appsecurity.app_security_handler.screenshots

import android.app.Activity
import org.mockito.ArgumentCaptor
import org.mockito.ArgumentMatchers.any
import org.mockito.Mockito.doThrow
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import kotlin.test.Test
import kotlin.test.assertEquals

internal class ScreenshotDetectorTest {
    private val activity = mock(Activity::class.java)
    private val events = mutableListOf<ScreenshotEvent>()
    private val errors = mutableListOf<RuntimeException>()

    private fun ScreenshotDetector.listen() = start(events::add, errors::add)

    private fun registered(target: Activity = activity): Activity.ScreenCaptureCallback {
        val callback = ArgumentCaptor.forClass(Activity.ScreenCaptureCallback::class.java)
        verify(target).registerScreenCaptureCallback(any(), callback.capture())
        return callback.value
    }

    @Test
    fun `unsupported below Android 14`() {
        val detector = ScreenshotDetector(sdkInt = 33)
        detector.setActivity(activity)
        detector.listen()
        detector.stop()
        assertEquals(listOf(ScreenshotEvent.UNSUPPORTED), events)
        verifyNoInteractions(activity)
    }

    @Test
    fun `registers only while someone listens and reports every screenshot`() {
        val detector = ScreenshotDetector(sdkInt = 34)
        detector.setActivity(activity)
        verifyNoInteractions(activity)

        detector.listen()
        val callback = registered()
        callback.onScreenCaptured()
        callback.onScreenCaptured()
        assertEquals(listOf(ScreenshotEvent.TAKEN, ScreenshotEvent.TAKEN), events)

        detector.stop()
        detector.stop()
        verify(activity, times(1)).unregisterScreenCaptureCallback(callback)
    }

    @Test
    fun `follows the activity`() {
        val detector = ScreenshotDetector(sdkInt = 34)
        detector.listen()
        assertEquals(emptyList(), events)

        detector.setActivity(activity)
        val callback = registered()
        detector.setActivity(null)
        verify(activity).unregisterScreenCaptureCallback(callback)

        val recreated = mock(Activity::class.java)
        detector.setActivity(recreated)
        registered(recreated).onScreenCaptured()
        assertEquals(listOf(ScreenshotEvent.TAKEN), events)
    }

    @Test
    fun `reports an error when Android refuses`() {
        doThrow(SecurityException()).`when`(activity).registerScreenCaptureCallback(any(), any())
        val detector = ScreenshotDetector(sdkInt = 34)
        detector.setActivity(activity)
        detector.listen()
        detector.stop()
        assertEquals(1, errors.size)
        assertEquals(emptyList(), events)
    }
}
