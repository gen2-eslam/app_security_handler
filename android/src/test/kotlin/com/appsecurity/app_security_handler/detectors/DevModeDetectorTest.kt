package com.appsecurity.app_security_handler.detectors

import android.content.ContentResolver
import android.provider.Settings
import org.mockito.MockedStatic
import org.mockito.Mockito.mock
import org.mockito.Mockito.mockStatic
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals

internal class DevModeDetectorTest {
    private val contentResolver = mock(ContentResolver::class.java)
    private val settings: MockedStatic<Settings.Global> = mockStatic(Settings.Global::class.java)
    private val detector = DevModeDetector(contentResolver, sdkInt = 36)

    @AfterTest
    fun closeSettings() = settings.close()

    // The key is written out, so a wrong constant in the detector fails here.
    private fun whenSettingIsRead() =
        settings.`when`<Int> {
            Settings.Global.getInt(contentResolver, "development_settings_enabled", 0)
        }

    @Test
    fun `active when developer options are on`() {
        whenSettingIsRead().thenReturn(1)
        assertEquals(DetectionResult(DetectionState.ACTIVE), detector.check())
    }

    @Test
    fun `inactive when developer options are off or were never turned on`() {
        whenSettingIsRead().thenReturn(0)
        assertEquals(DetectionResult(DetectionState.INACTIVE), detector.check())
    }

    @Test
    fun `off is not trusted on Android 17`() {
        val detector = DevModeDetector(contentResolver, sdkInt = 37)
        whenSettingIsRead().thenReturn(0, 1)
        assertEquals(DetectionState.UNKNOWN, detector.check().state)
        assertEquals(DetectionState.ACTIVE, detector.check().state)
    }

    @Test
    fun `reads the setting again on every check`() {
        whenSettingIsRead().thenReturn(0, 1)
        assertEquals(DetectionState.INACTIVE, detector.check().state)
        assertEquals(DetectionState.ACTIVE, detector.check().state)
    }

    @Test
    fun `unknown when Android refuses the query`() {
        whenSettingIsRead().thenThrow(SecurityException())
        assertEquals(DetectionResult(DetectionState.UNKNOWN), detector.check())
    }
}
