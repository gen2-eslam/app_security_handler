package com.appsecurity.app_security_handler.recording

import android.app.Activity
import android.view.WindowManager
import android.view.WindowManager.SCREEN_RECORDING_STATE_NOT_VISIBLE
import android.view.WindowManager.SCREEN_RECORDING_STATE_VISIBLE
import com.appsecurity.app_security_handler.recording.ScreenRecordingStatus.NOT_RECORDING
import com.appsecurity.app_security_handler.recording.ScreenRecordingStatus.RECORDING
import com.appsecurity.app_security_handler.recording.ScreenRecordingStatus.UNSUPPORTED
import org.mockito.ArgumentMatchers.any
import org.mockito.Mockito.doThrow
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import java.util.function.Consumer
import kotlin.test.Test
import kotlin.test.assertEquals

internal class ScreenRecordingDetectorTest {
    private val statuses = mutableListOf<ScreenRecordingStatus>()
    private val errors = mutableListOf<RuntimeException>()

    private fun ScreenRecordingDetector.listen() = start(statuses::add, errors::add)

    private class Screen(initialState: Int = SCREEN_RECORDING_STATE_NOT_VISIBLE) {
        lateinit var callback: Consumer<Int>
        val windowManager: WindowManager = mock(WindowManager::class.java)
        val activity: Activity = mock(Activity::class.java)

        init {
            `when`(activity.windowManager).thenReturn(windowManager)
            `when`(windowManager.addScreenRecordingCallback(any(), any())).thenAnswer {
                callback = it.getArgument(1)
                initialState
            }
        }
    }

    @Test
    fun `unsupported below Android 15`() {
        val activity = mock(Activity::class.java)
        val detector = ScreenRecordingDetector(sdkInt = 34)
        detector.setActivity(activity)
        detector.listen()
        detector.stop()
        assertEquals(listOf(UNSUPPORTED), statuses)
        verifyNoInteractions(activity)
    }

    @Test
    fun `reports a recording that already runs`() {
        val detector = ScreenRecordingDetector(sdkInt = 35)
        detector.setActivity(Screen(SCREEN_RECORDING_STATE_VISIBLE).activity)
        detector.listen()
        assertEquals(listOf(RECORDING), statuses)
    }

    @Test
    fun `registers only while someone listens and reports every change`() {
        val screen = Screen()
        val detector = ScreenRecordingDetector(sdkInt = 35)
        detector.setActivity(screen.activity)
        verifyNoInteractions(screen.windowManager)

        detector.listen()
        screen.callback.accept(SCREEN_RECORDING_STATE_VISIBLE)
        screen.callback.accept(SCREEN_RECORDING_STATE_NOT_VISIBLE)
        assertEquals(listOf(NOT_RECORDING, RECORDING, NOT_RECORDING), statuses)

        detector.stop()
        detector.stop()
        verify(screen.windowManager, times(1)).removeScreenRecordingCallback(screen.callback)
    }

    @Test
    fun `follows the activity`() {
        val detector = ScreenRecordingDetector(sdkInt = 35)
        detector.listen()
        assertEquals(emptyList(), statuses)

        val first = Screen()
        detector.setActivity(first.activity)
        detector.setActivity(null)
        verify(first.windowManager).removeScreenRecordingCallback(first.callback)

        detector.setActivity(Screen(SCREEN_RECORDING_STATE_VISIBLE).activity)
        assertEquals(listOf(NOT_RECORDING, RECORDING), statuses)
    }

    @Test
    fun `reports an error when Android refuses`() {
        val screen = Screen()
        doThrow(SecurityException())
            .`when`(screen.windowManager)
            .addScreenRecordingCallback(any(), any())
        val detector = ScreenRecordingDetector(sdkInt = 35)
        detector.setActivity(screen.activity)
        detector.listen()
        detector.stop()
        assertEquals(1, errors.size)
        assertEquals(emptyList(), statuses)
    }
}
