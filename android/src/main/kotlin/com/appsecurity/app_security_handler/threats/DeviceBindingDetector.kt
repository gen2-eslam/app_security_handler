package com.appsecurity.app_security_handler.threats

import android.content.SharedPreferences
import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector
import java.security.MessageDigest

/**
 * Reports that the app's data came from another device, for example from a
 * backup.
 *
 * The first check remembers a hash of the Android ID next to the app's data.
 * The ID stays the same after a reinstall, and changes on another device or
 * after a factory reset.
 */
internal class DeviceBindingDetector(
    private val preferences: SharedPreferences,
    private val readDeviceId: () -> String?,
) : ThreatDetector {
    override val id = "deviceBinding"

    override fun check(): DetectionResult {
        val current = hashedId() ?: return unknown()
        val saved = preferences.getString(KEY, null)
        if (saved == null) preferences.edit().putString(KEY, current).apply()
        return resultOf(
            if (saved == null || saved == current) emptyList() else listOf("deviceChanged"),
        )
    }

    /** Accepts the current device from now on. */
    fun reset() {
        preferences.edit().putString(KEY, hashedId()).apply()
    }

    private fun hashedId(): String? =
        readDeviceId()?.let { id ->
            MessageDigest.getInstance("SHA-256").digest(id.toByteArray())
                .joinToString("") { "%02x".format(it) }
        }

    private companion object {
        const val KEY = "device"
    }
}
