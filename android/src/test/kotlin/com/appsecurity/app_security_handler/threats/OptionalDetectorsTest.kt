package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionState
import java.io.File
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

internal class OptionalDetectorsTest {
    private val marker = File.createTempFile("biometrics", null).apply { delete() }

    @AfterTest
    fun cleanUp() {
        marker.delete()
    }

    @Test
    fun `only services from an unknown source are reported`() {
        val installers = mapOf("talkback.store" to "com.android.vending", "other.store" to "my.store")
        fun check(
            vararg services: EnabledService,
            config: Map<String, Any> = emptyMap(),
        ) = AccessibilityDetector({ services.toList() }, installers::get).check(config)

        assertEquals(resultOf(emptyList()), check())
        assertEquals(
            resultOf(emptyList()),
            check(EnabledService("samsung", true), EnabledService("talkback.store", false)),
        )
        val bad = EnabledService("bad", false)
        assertEquals(resultOf(listOf("app:bad")), check(bad, bad))
        assertEquals(
            resultOf(emptyList()),
            check(bad, config = mapOf("trustedAccessibilityApps" to listOf("bad"))),
        )
        val other = EnabledService("other.store", false)
        assertEquals(resultOf(listOf("app:other.store")), check(other))
        assertEquals(
            resultOf(emptyList()),
            check(other, config = mapOf("androidStores" to listOf("my.store"))),
        )
    }

    @Test
    fun `an old system is found only against a minimum`() {
        fun check(
            sdk: Int? = null,
            patch: String? = null,
            current: String = "2025-06-05",
        ) = OutdatedSystemDetector(30, current)
            .check(mapOf("minimumAndroidSdk" to sdk, "minimumAndroidSecurityPatch" to patch))

        assertEquals(unknown("notConfigured"), check())
        assertEquals(resultOf(emptyList()), check(sdk = 30, patch = "2025-06-05"))
        assertEquals(resultOf(listOf("sdk:30")), check(sdk = 31))
        assertEquals(resultOf(listOf("securityPatch:2025-06-05")), check(patch = "2025-06-06"))
        assertEquals(DetectionState.UNKNOWN, check(patch = "2025-01-01", current = "").state)
        assertEquals(resultOf(listOf("sdk:30")), check(sdk = 31, patch = "2025-01-01", current = ""))
    }

    private class FakeKey : BiometricKey {
        var current = BiometricKey.State.MISSING
        var hasBiometrics = true

        override fun state() = current

        override fun create(): Boolean {
            if (hasBiometrics) current = BiometricKey.State.VALID
            return hasBiometrics
        }

        override fun delete() {
            current = BiometricKey.State.MISSING
        }
    }

    @Test
    fun `changed biometrics stay detected until they are accepted`() {
        val key = FakeKey().apply { hasBiometrics = false }
        val detector = BiometricsDetector(key, marker)
        assertEquals(unknown("noBiometrics"), detector.check())

        // Without a first check there is nothing to accept.
        detector.reset()
        assertFalse(marker.exists())

        key.hasBiometrics = true
        assertEquals(resultOf(emptyList()), detector.check())
        assertEquals(resultOf(emptyList()), detector.check())
        assertTrue(marker.exists())

        key.current = BiometricKey.State.INVALIDATED
        assertEquals(resultOf(listOf("changed")), detector.check())
        assertEquals(resultOf(listOf("changed")), detector.check())
        detector.reset()
        assertEquals(resultOf(emptyList()), detector.check())

        // Android deletes the key together with the screen lock.
        key.current = BiometricKey.State.MISSING
        assertEquals(resultOf(listOf("removed")), detector.check())
        assertEquals(resultOf(listOf("removed")), detector.check())
    }
}
