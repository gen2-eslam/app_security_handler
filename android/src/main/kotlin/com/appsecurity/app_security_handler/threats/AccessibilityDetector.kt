package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult

/** An accessibility service that the user turned on. */
internal data class EnabledService(
    val packageName: String,
    val isSystemApp: Boolean,
)

/**
 * Finds accessibility services that did not come with the system or from a
 * trusted store. Malware uses them to read the screen and tap for the user.
 */
internal class AccessibilityDetector(
    private val readServices: () -> List<EnabledService>,
    private val readInstaller: (String) -> String?,
) : ConfigurableThreatDetector {
    override val id = "untrustedAccessibility"

    override fun check(config: Map<*, *>): DetectionResult {
        val stores = (config["androidStores"] as? List<*>).orEmpty() + GOOGLE_PLAY
        val trusted = (config["trustedAccessibilityApps"] as? List<*>).orEmpty()
        return resultOf(
            readServices()
                .filter { !it.isSystemApp && it.packageName !in trusted }
                .filter { readInstaller(it.packageName) !in stores }
                .map { "app:${it.packageName}" }
                .distinct(),
        )
    }

    private companion object {
        const val GOOGLE_PLAY = "com.android.vending"
    }
}
