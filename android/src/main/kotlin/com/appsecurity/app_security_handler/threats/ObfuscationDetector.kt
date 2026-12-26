package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector

/** Finds out whether R8 renamed the classes of the app, by looking at one of them. */
internal class ObfuscationDetector(
    private val probeName: String = ObfuscationProbe::class.java.name,
) : ThreatDetector {
    override val id = "obfuscationIssues"

    override fun check(): DetectionResult =
        resultOf(if (probeName.endsWith("Probe")) listOf("android") else emptyList())
}

/** Nothing refers to this class by name, so R8 is free to rename it. */
internal class ObfuscationProbe
