package com.appsecurity.app_security_handler.detectors

import android.app.KeyguardManager

/**
 * Finds out whether the device has a PIN, pattern or password.
 *
 * [DetectionState.ACTIVE] means that one is set, so here the risky state is
 * [DetectionState.INACTIVE].
 *
 * Android does not announce changes to the screen lock, so this check is not
 * observable.
 */
internal class PasscodeDetector(
    private val keyguardManager: KeyguardManager,
) : ThreatDetector {
    override val id = "passcode"

    // Not isKeyguardSecure, which is also true when only the SIM is locked.
    override fun check(): DetectionResult =
        try {
            DetectionResult(
                if (keyguardManager.isDeviceSecure) {
                    DetectionState.ACTIVE
                } else {
                    DetectionState.INACTIVE
                },
            )
        } catch (_: RuntimeException) {
            DetectionResult(DetectionState.UNKNOWN)
        }
}
