package com.appsecurity.app_security_handler.detectors

import android.content.ContentResolver
import android.os.Build
import android.provider.Settings

/**
 * Finds out whether the developer options are turned on.
 *
 * The setting can only be changed outside the app, so this check is not
 * observable. Dart checks again when the app resumes.
 */
internal class DevModeDetector(
    private val contentResolver: ContentResolver,
    private val sdkInt: Int = Build.VERSION.SDK_INT,
) : ThreatDetector {
    override val id = "devMode"

    override fun check(): DetectionResult =
        try {
            // Android does not store the setting until it is first changed, so
            // a missing value means off.
            val enabled =
                Settings.Global.getInt(
                    contentResolver,
                    Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,
                    0,
                )
            DetectionResult(
                when {
                    enabled != 0 -> DetectionState.ACTIVE
                    // Android 17 can answer 0 to every app, so there it does not mean off.
                    sdkInt >= 37 -> DetectionState.UNKNOWN
                    else -> DetectionState.INACTIVE
                },
            )
        } catch (_: RuntimeException) {
            DetectionResult(DetectionState.UNKNOWN)
        }
}
