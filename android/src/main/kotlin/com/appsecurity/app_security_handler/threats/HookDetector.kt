package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector

/** Looks for hooking frameworks inside this process, such as Frida and LSPosed. */
internal class HookDetector(
    private val probe: DeviceProbe,
) : ThreatDetector {
    override val id = "hooks"

    override fun check(): DetectionResult {
        val maps = probe.lines("/proc/self/maps")
        val findings =
            buildList {
                val files = maps.orEmpty().map(::searchable)
                LIBRARIES.filter { name -> files.any { name in it } }.forEach { add("library:$it") }
                val threads = probe.threadNames()
                THREADS.filter { name -> threads.any { it.startsWith(name) } }.forEach {
                    add("thread:$it")
                }
                CLASSES.filter(probe::hasClass).forEach { add("class:$it") }
                if (probe.isLocalPortOpen(FRIDA_PORT)) add("port:$FRIDA_PORT")
            }
        return if (findings.isEmpty() && maps == null) unknown() else resultOf(findings)
    }

    /** Folders under /data/app have random names, which can contain any short word. */
    private fun searchable(line: String): String {
        val path = '/' + line.substringAfter('/', "")
        return (if (path.startsWith("/data/app/")) path.substringAfterLast('/') else path).lowercase()
    }

    private companion object {
        const val FRIDA_PORT = 27042
        val LIBRARIES =
            listOf(
                "frida", "xposed", "lspd", "lspatch", "libsubstrate", "libriru", "libsandhook",
                "libwhale", "libpine",
            )
        val THREADS = listOf("gum-js-loop", "pool-frida", "frida-", "linjector")
        val CLASSES =
            listOf("de.robv.android.xposed.XposedBridge", "com.saurik.substrate.MS$2")
    }
}
