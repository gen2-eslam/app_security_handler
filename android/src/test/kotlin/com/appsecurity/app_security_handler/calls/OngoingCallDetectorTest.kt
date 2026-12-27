package com.appsecurity.app_security_handler.calls

import android.media.AudioManager
import android.os.Handler
import android.os.Looper
import org.mockito.ArgumentCaptor
import org.mockito.ArgumentMatchers.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.mockConstruction
import org.mockito.Mockito.mockStatic
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import kotlin.test.Test
import kotlin.test.assertEquals

internal class OngoingCallDetectorTest {
    private val audio = mock(AudioManager::class.java)
    private val states = mutableListOf<CallState>()
    private val detector = OngoingCallDetector(audio, sdkInt = 34)

    private fun start(mode: Int): AudioManager.OnModeChangedListener {
        `when`(audio.mode).thenReturn(mode)
        val listener = ArgumentCaptor.forClass(AudioManager.OnModeChangedListener::class.java)
        detector.start(states::add)
        verify(audio).addOnModeChangedListener(any(), listener.capture())
        return listener.value
    }

    @Test
    fun `reports a call that starts and stops, without repeats`() {
        val listener = start(AudioManager.MODE_NORMAL)
        assertEquals(emptyList(), states)
        listener.onModeChanged(AudioManager.MODE_RINGTONE)
        listener.onModeChanged(AudioManager.MODE_IN_CALL)
        listener.onModeChanged(AudioManager.MODE_IN_COMMUNICATION)
        listener.onModeChanged(AudioManager.MODE_NORMAL)
        assertEquals(listOf(CallState.STARTED, CallState.STOPPED), states)
    }

    @Test
    fun `reports a call that was already running, and nothing after stop`() {
        val listener = start(AudioManager.MODE_IN_COMMUNICATION)
        detector.stop()
        listener.onModeChanged(AudioManager.MODE_NORMAL)
        assertEquals(listOf(CallState.ONGOING), states)
        verify(audio).removeOnModeChangedListener(listener)
    }

    @Test
    fun `a call whose sound goes to another device is still a call`() {
        val listener = start(AudioManager.MODE_CALL_REDIRECT)
        assertEquals(listOf(CallState.ONGOING), states)
        listener.onModeChanged(AudioManager.MODE_NORMAL)
        listener.onModeChanged(AudioManager.MODE_COMMUNICATION_REDIRECT)
        listener.onModeChanged(AudioManager.MODE_IN_COMMUNICATION)
        listener.onModeChanged(AudioManager.MODE_CALL_SCREENING)
        assertEquals(
            listOf(CallState.ONGOING, CallState.STOPPED, CallState.STARTED, CallState.STOPPED),
            states,
        )
    }

    @Test
    fun `asks again on older versions`() {
        val tasks = mutableListOf<Runnable>()
        val looper = mockStatic(Looper::class.java)
        mockConstruction(Handler::class.java) { handler, _ ->
            `when`(handler.postDelayed(any(), org.mockito.ArgumentMatchers.anyLong())).thenAnswer {
                tasks.add(it.getArgument(0))
            }
        }.use {
            `when`(audio.mode).thenReturn(AudioManager.MODE_NORMAL)
            OngoingCallDetector(audio, sdkInt = 30).start(states::add)
            `when`(audio.mode).thenReturn(AudioManager.MODE_IN_CALL)
            tasks.last().run()
            assertEquals(listOf(CallState.STARTED), states)
            assertEquals(2, tasks.size)
        }
        looper.close()
    }
}
