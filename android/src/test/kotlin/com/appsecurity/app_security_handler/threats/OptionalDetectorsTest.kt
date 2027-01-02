package com.appsecurity.app_security_handler.threats

import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import com.appsecurity.app_security_handler.detectors.DetectionState
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import java.io.File
import java.security.UnrecoverableKeyException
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
        ) = AccessibilityDetector({ services.toList() }, installers::get) { setOf("good") }.check(config)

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
        assertEquals(
            resultOf(emptyList()),
            check(bad, config = mapOf("trustedAccessibilityApps" to listOf("bad:good"))),
        )
        // Another app with the same name.
        assertEquals(
            resultOf(listOf("app:bad")),
            check(bad, config = mapOf("trustedAccessibilityApps" to listOf("bad:other"))),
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

    @Test
    fun `insecure settings are reported unless they are accepted`() {
        fun check(
            settings: AppSettings,
            vararg accepted: String,
        ) = InsecureSettingsDetector { settings }
            .check(mapOf("acceptedSettings" to accepted.toList()))

        val safe = AppSettings(allowsBackup = false, allowsHttp = false, openComponents = emptyList())
        assertEquals(resultOf(emptyList()), check(safe))
        val open = AppSettings(allowsBackup = true, allowsHttp = true, listOf("b.B", "a.A", "b.B"))
        assertEquals(
            resultOf(listOf("backup", "http", "exported:a.A", "exported:b.B")),
            check(open),
        )
        assertEquals(resultOf(listOf("http", "exported:b.B")), check(open, "backup", "exported:a.A"))
        assertEquals(
            resultOf(emptyList()),
            check(open, "backup", "http", "exported:a.A", "exported:b.B"),
        )
    }

    @Test
    fun `a permission that every app gets does not protect anything`() {
        val packages = mock(PackageManager::class.java)
        fun permission(
            name: String,
            level: Int,
        ) {
            val info = mock(PermissionInfo::class.java)
            `when`(info.protection).thenReturn(level)
            `when`(packages.getPermissionInfo(name, 0)).thenReturn(info)
        }
        permission("normal", PermissionInfo.PROTECTION_NORMAL)
        permission("dangerous", PermissionInfo.PROTECTION_DANGEROUS)
        permission("signature", PermissionInfo.PROTECTION_SIGNATURE)
        `when`(packages.getPermissionInfo("missing", 0))
            .thenThrow(PackageManager.NameNotFoundException())

        fun isOpen(name: String?) = InsecureSettingsDetector.isOpenToAll(packages, name)
        assertTrue(isOpen(null))
        assertTrue(isOpen("normal"))
        assertFalse(isOpen("dangerous"))
        assertFalse(isOpen("signature"))
        // Such as one of Google Play services on a phone without them.
        assertFalse(isOpen("missing"))
    }

    @Test
    fun `a proxy and added authorities are reported`() {
        fun check(
            proxy: String?,
            vararg authorities: String,
        ) = TrafficInterceptionDetector({ proxy }, { authorities.toList() }).check()

        assertEquals(resultOf(emptyList()), check(null))
        assertEquals(resultOf(listOf("proxy:10.0.0.2:8888")), check("10.0.0.2:8888"))
        assertEquals(
            resultOf(listOf("proxy:automatic", "certificate:CN=A", "certificate:CN=B")),
            check("automatic", "CN=B", "CN=A", "CN=B"),
        )
    }

    @Test
    fun `only a keyboard from an unknown source is reported`() {
        val installers = mapOf("play" to "com.android.vending", "other" to "my.store")
        fun check(
            keyboard: Keyboard?,
            config: Map<String, Any> = emptyMap(),
        ) = KeyboardDetector({ keyboard }, installers::get) { setOf("good") }.check(config)

        assertEquals(unknown("noKeyboard"), check(null))
        assertEquals(resultOf(emptyList()), check(Keyboard("system", true)))
        assertEquals(resultOf(emptyList()), check(Keyboard("play", false)))
        val bad = Keyboard("bad", false)
        assertEquals(resultOf(listOf("app:bad")), check(bad))
        assertEquals(
            resultOf(emptyList()),
            check(bad, mapOf("trustedKeyboards" to listOf("bad"))),
        )
        assertEquals(
            resultOf(emptyList()),
            check(bad, mapOf("trustedKeyboards" to listOf("bad:good"))),
        )
        assertEquals(
            resultOf(listOf("app:bad")),
            check(bad, mapOf("trustedKeyboards" to listOf("bad:other"))),
        )
        val other = Keyboard("other", false)
        assertEquals(resultOf(listOf("app:other")), check(other))
        assertEquals(
            resultOf(emptyList()),
            check(other, mapOf("androidStores" to listOf("my.store"))),
        )
    }

    @Test
    fun `a key store that fails does not mean that the biometrics changed`() {
        fun isInvalidated(
            message: String?,
            cause: Throwable? = null,
        ) = SystemBiometricKey.isInvalidated(
            UnrecoverableKeyException(message).apply { if (cause != null) initCause(cause) },
        )
        // The messages of Android 11 to 13.
        assertTrue(isInvalidated("User changed or deleted their auth credentials"))
        assertTrue(isInvalidated("Key permanently invalidated"))
        assertFalse(isInvalidated("Failed to obtain information about key", Exception("busy")))
        assertFalse(isInvalidated("Key algorithm unknown"))
        assertFalse(isInvalidated(null))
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
