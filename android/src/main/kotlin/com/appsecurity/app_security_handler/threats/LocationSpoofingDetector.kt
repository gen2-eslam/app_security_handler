package com.appsecurity.app_security_handler.threats

import android.annotation.SuppressLint
import android.location.Location
import android.location.LocationManager
import android.os.Build
import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector

/**
 * Finds out whether another app supplied the last known location.
 *
 * It never asks for the location permission. Without it, the answer is unknown.
 */
internal class LocationSpoofingDetector(
    private val locationManager: LocationManager,
    private val hasPermission: () -> Boolean,
) : ThreatDetector {
    override val id = "locationSpoofing"

    @SuppressLint("MissingPermission")
    override fun check(): DetectionResult {
        if (!hasPermission()) return unknown("noPermission")
        val locations =
            locationManager.allProviders.mapNotNull {
                try {
                    locationManager.getLastKnownLocation(it)
                } catch (_: SecurityException) {
                    // GPS needs the precise permission.
                    null
                }
            }
        if (locations.isEmpty()) return unknown("noLocation")
        return resultOf(locations.filter(::isMock).map { "provider:${it.provider}" })
    }

    private fun isMock(location: Location): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            location.isMock
        } else {
            @Suppress("DEPRECATION")
            location.isFromMockProvider
        }
}
