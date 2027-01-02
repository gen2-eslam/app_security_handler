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
        val sources = Sources()
        val maps = sources.read { probe.lines("/proc/self/maps") }
        val code = sources.read(probe::checkCode)
        val threadIds = sources.read(probe::threadIds)
        val openFiles = sources.read(probe::openFiles)
        val findings =
            buildList {
                // A file has many lines in the list, which has thousands.
                val files =
                    maps.orEmpty().mapTo(HashSet()) { it.substringAfter('/', "") }
                        .map { searchable("/$it") }
                LIBRARIES.filter { name -> files.any { name in it } }.forEach {
                    add("library:${it.removeSuffix(".")}")
                }
                if (sources.read(probe::hasLibraryInMemory) == true) add("library:memory")
                val threads = sources.read(probe::threadNames).orEmpty()
                THREADS.filter { name -> threads.any { it.startsWith(name) } }.forEach {
                    add("thread:$it")
                }
                val open = openFiles.orEmpty().map(::searchable)
                if (open.any { file -> PIPES.any { it in file } }) add("pipe")
                code?.modified.orEmpty().forEach { add("code:$it") }
                addAll(sources.read(probe::changedFunctions).orEmpty())
                addAll(sources.read(probe::differentAnswers).orEmpty())
                CLASSES.filter { sources.read { probe.hasClass(it) } == true }
                    .forEach { add("class:$it") }
                if (sources.read { probe.isLocalPortOpen(FRIDA_PORT) } == true) {
                    add("port:$FRIDA_PORT")
                }
            }
        val missing =
            when {
                maps == null -> "noMemoryMap"
                code == null -> "noCodeCheck"
                code.unchecked.isNotEmpty() -> "uncheckedCode:${code.unchecked.first()}"
                // A process always has a thread, and listing its files opens one.
                threadIds.isNullOrEmpty() -> "noThreads"
                openFiles.isNullOrEmpty() -> "noOpenFiles"
                else -> null
            }
        return sources.answer(findings, missing)
    }

    /** The folders of installed apps have random names, which can contain any short word. */
    private fun searchable(line: String): String {
        val path = '/' + line.substringAfter('/', "")
        val name = if (isInAppFolder(path)) path.substringAfterLast('/') else path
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
