package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector

/** Reports a device that keeps keys in software, where root can copy them. */
internal class SecureHardwareDetector(
    private val isHardwareBacked: () -> Boolean?,
) : ThreatDetector {
    override val id = "secureHardwareMissing"

    override fun check(): DetectionResult =
        when (isHardwareBacked()) {
            true -> resultOf(emptyList())
            false -> resultOf(listOf("software"))
            null -> unknown()
        }
}
