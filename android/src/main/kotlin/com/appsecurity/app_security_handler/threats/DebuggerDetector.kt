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
    private val pause: () -> Unit = { Thread.sleep(PAUSE_MILLIS) },
    private val isJavaDebuggerAttached: () -> Boolean,
) : ThreatDetector {
    override val id = "debugger"

    override fun check(): DetectionResult {
        val tracer = tracerOf("/proc/self/status")
        val findings =
            buildList {
                if (isJavaDebuggerAttached()) add("java")
                if (isTraced() && isStillTraced()) add("native")
                if (isDebuggable) add("debuggable")
            }
        val missing =
            when {
                tracer == null -> "noStatus"
                // Every app has at least one thread.
                probe.threadIds().isEmpty() -> "noThreads"
                else -> probe.limitation
            }
        return if (findings.isEmpty() && missing != null) unknown(missing) else resultOf(findings)
    }

    /** A debugger is attached to single threads, and the file of the process has only the main one. */
    private fun isTraced(): Boolean =
        (listOf("/proc/self/status") + probe.threadIds().map { "/proc/self/task/$it/status" })
            .any { (tracerOf(it) ?: 0) != 0 }

    /** Android itself attaches for a moment, for example to report that an app hangs. */
    private fun isStillTraced(): Boolean {
        pause()
        return isTraced()
    }

    private fun tracerOf(path: String): Int? =
        probe.lines(path).orEmpty().firstOrNull { it.startsWith("TracerPid:") }
            ?.substringAfter(':')?.trim()?.toIntOrNull()

    private companion object {
        const val PAUSE_MILLIS = 500L
    }
}
