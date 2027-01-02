package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult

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

    /** [missing] is what the check could not see, if anything. */
    fun answer(
        findings: List<String>,
        missing: String? = null,
    ): DetectionResult {
        val reason = error ?: missing
        return if (findings.isEmpty() && reason != null) unknown(reason) else resultOf(findings)
    }
}

/**
 * Whether Android keeps installed apps here. An app can be on a card that the user made a part
 * of the device. The folders in it have random names.
 */
internal fun isInAppFolder(path: String): Boolean = APP_FOLDER.containsMatchIn(path)

private val APP_FOLDER = Regex("^(/mnt/expand/[^/]+/app|/data/app)/")
