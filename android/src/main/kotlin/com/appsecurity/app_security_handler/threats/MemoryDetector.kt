package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.DetectionState
import com.appsecurity.app_security_handler.detectors.ThreatDetector

/**
 * Finds changes to the code of this process and to the tables that lead to it.
 *
 * It shares its scans with [HookDetector], which also looks for the names of known tools. This
 * one needs no name, and also looks at memory that lost its protection, at libraries that hide
 * from the linker, and at the functions of this package.
 */
internal class MemoryDetector(private val probe: DeviceProbe) : ThreatDetector {
    override val id = "memoryTampering"

    override fun check(): DetectionResult {
        val sources = Sources()
        val code = sources.read(probe::checkCode)
        val changes = sources.read(probe::memoryChanges)
        val findings =
            code?.modified.orEmpty().map { "code:$it" } +
                sources.read(probe::changedFunctions).orEmpty() +
                listOfNotNull(
                    "library:memory".takeIf { sources.read(probe::hasLibraryInMemory) == true },
                ) + changes.orEmpty()
        val missing =
            when {
                code == null -> "noCodeCheck"
                changes == null -> "noMemoryMap"
                code.unchecked.isNotEmpty() -> "uncheckedCode:${code.unchecked.first()}"
                else -> null
            }
        val result = sources.answer(findings.distinct(), missing, isWeak = ::isWeak)
        val gap = sources.gap(missing)
        return if (result.state == DetectionState.ACTIVE && gap != null) {
            DetectionResult(result.state, result.details + "unchecked:$gap")
        } else {
            result
        }
    }

    private companion object {
        /** Honest libraries can cause these too, so alone they are no proof. */
        fun isWeak(finding: String) =
            finding == "library:memory" || finding.startsWith("writableTable:")
    }
}
