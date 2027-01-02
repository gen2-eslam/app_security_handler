package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.DetectionState

/**
 * Reads the sources of one check, so that one that fails does not hide what the others found.
 *
 * Without a finding, a source that failed makes the check unknown.
 */
internal class Sources {
    private var error: String? = null

    fun <T> read(source: () -> T): T? =
        try {
            source()
        } catch (failure: Throwable) {
            // Also an Error, such as a missing native library.
            error = error ?: "error:${failure.javaClass.simpleName}"
            null
        }

    /** Why a part of the check has no answer, or null. */
    fun gap(missing: String? = null): String? = error ?: missing

    /**
     * [missing] is what the check could not see, if anything. Findings that are all weak are in
     * the details, but are no detection.
     */
    fun answer(
        findings: List<String>,
        missing: String? = null,
        isWeak: (String) -> Boolean = { false },
    ): DetectionResult {
        val reason = gap(missing)
        return when {
            !findings.all(isWeak) -> resultOf(findings)
            reason != null -> unknown(reason, *findings.toTypedArray())
            else -> DetectionResult(DetectionState.INACTIVE, findings)
        }
    }
}

/**
 * Whether Android keeps installed apps here. An app can be on a card that the user made a part
 * of the device. The folders in it have random names.
 */
internal fun isInAppFolder(path: String): Boolean = APP_FOLDER.containsMatchIn(path)

private val APP_FOLDER = Regex("^(/mnt/expand/[^/]+/app|/data/app)/")
