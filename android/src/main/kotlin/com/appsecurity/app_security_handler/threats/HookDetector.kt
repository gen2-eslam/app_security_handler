package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector

/**
 * Looks for hooking frameworks inside this process, such as Frida and LSPosed.
 *
 * Most checks look for known names, which a changed version can avoid. The code
 * check does not need a name: it compares the code in memory with its file. Nor
 * does the function check: it finds functions that now lead to other code. The last
 * one finds Java methods that give wrong answers, however they were replaced.
 */
internal class HookDetector(
    private val probe: DeviceProbe,
    packageName: String = "",
) : ThreatDetector {
    override val id = "hooks"

    /** The app's own folder, whose name can contain any word. */
    private val ownFolder = "/${packageName.lowercase()}/"

    override fun check(): DetectionResult {
        val maps = probe.lines("/proc/self/maps")
        val modifiedCode = probe.modifiedCode()
        val findings =
            buildList {
                val files = maps.orEmpty().map(::searchable)
                LIBRARIES.filter { name -> files.any { name in it } }.forEach {
                    add("library:${it.removeSuffix(".")}")
                }
                if (probe.hasLibraryInMemory()) add("library:memory")
                val threads = probe.threadNames()
                THREADS.filter { name -> threads.any { it.startsWith(name) } }.forEach {
                    add("thread:$it")
                }
                val open = probe.openFiles().map(::searchable)
                if (open.any { file -> PIPES.any { it in file } }) add("pipe")
                modifiedCode.orEmpty().forEach { add("code:$it") }
                addAll(probe.changedFunctions())
                addAll(probe.differentAnswers())
                CLASSES.filter(probe::hasClass).forEach { add("class:$it") }
                if (probe.isLocalPortOpen(FRIDA_PORT)) add("port:$FRIDA_PORT")
            }
        val isIncomplete = maps == null || modifiedCode == null
        return if (findings.isEmpty() && isIncomplete) unknown() else resultOf(findings)
    }

    /** Folders under /data/app have random names, which can contain any short word. */
    private fun searchable(line: String): String {
        val path = '/' + line.substringAfter('/', "")
        val name = if (path.startsWith("/data/app/")) path.substringAfterLast('/') else path
        // An honest app can have this word in its name, and "frida" is a part of it.
        return name.lowercase().replace(ownFolder, "/").replace("friday", "")
    }

    private companion object {
        const val FRIDA_PORT = 27042
        val LIBRARIES =
            listOf(
                "frida", "xposed", "lspd", "lspatch", "libsubstrate", "libriru", "libsandhook",
                "libwhale", "libpine.",
            )
        val THREADS = listOf("gum-js-loop", "pool-frida", "frida-", "linjector")
        val PIPES = listOf("linjector", "frida")
        val CLASSES =
            listOf("de.robv.android.xposed.XposedBridge", "com.saurik.substrate.MS$2")
    }
}
