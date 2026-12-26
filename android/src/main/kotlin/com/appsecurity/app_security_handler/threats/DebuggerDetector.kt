package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector

/**
 * Finds an attached Java or native debugger, and an app that allows one.
 *
 * Debug builds allow one, so they are always reported.
 */
internal class DebuggerDetector(
    private val probe: DeviceProbe,
    private val isDebuggable: Boolean,
    private val isJavaDebuggerAttached: () -> Boolean,
) : ThreatDetector {
    override val id = "debugger"

    override fun check(): DetectionResult {
        val tracer =
            probe.lines("/proc/self/status").orEmpty()
                .firstOrNull { it.startsWith("TracerPid:") }
                ?.substringAfter(':')?.trim()?.toIntOrNull()
        val findings =
            buildList {
                if (isJavaDebuggerAttached()) add("java")
                if (tracer != null && tracer != 0) add("native")
                if (isDebuggable) add("debuggable")
            }
        return if (findings.isEmpty() && tracer == null) unknown() else resultOf(findings)
    }
}
