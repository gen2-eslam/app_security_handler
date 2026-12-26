package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.DetectionState
import com.appsecurity.app_security_handler.detectors.ThreatDetector

/** A check that compares the app with what the developer expects. */
internal interface ConfigurableThreatDetector : ThreatDetector {
    fun check(config: Map<*, *>): DetectionResult

    override fun check(): DetectionResult = check(emptyMap<String, Any>())
}

/** Any finding is a detection. */
internal fun resultOf(findings: List<String>) =
    DetectionResult(
        if (findings.isEmpty()) DetectionState.INACTIVE else DetectionState.ACTIVE,
        findings,
    )

internal fun unknown(vararg details: String) =
    DetectionResult(DetectionState.UNKNOWN, details.toList())
