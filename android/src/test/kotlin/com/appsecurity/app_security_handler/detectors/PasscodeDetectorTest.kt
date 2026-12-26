package com.appsecurity.app_security_handler.detectors

import android.app.KeyguardManager
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import kotlin.test.Test
import kotlin.test.assertEquals

internal class PasscodeDetectorTest {
    private val keyguardManager = mock(KeyguardManager::class.java)
    private val detector = PasscodeDetector(keyguardManager)

    @Test
    fun `active when the device has a secure lock`() {
        `when`(keyguardManager.isDeviceSecure).thenReturn(true)
        assertEquals(DetectionResult(DetectionState.ACTIVE), detector.check())
    }

    @Test
    fun `inactive when only the SIM is locked`() {
        `when`(keyguardManager.isDeviceSecure).thenReturn(false)
        `when`(keyguardManager.isKeyguardSecure).thenReturn(true)
        assertEquals(DetectionResult(DetectionState.INACTIVE), detector.check())
    }

    @Test
    fun `unknown when Android refuses the query`() {
        `when`(keyguardManager.isDeviceSecure).thenThrow(SecurityException())
        assertEquals(DetectionResult(DetectionState.UNKNOWN), detector.check())
    }
}
