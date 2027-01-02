package com.appsecurity.app_security_handler.threats

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.content.pm.ApplicationInfo
import android.view.accessibility.AccessibilityManager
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
    /** The hashes of the certificates of an app. */
    private val readCertificates: (String) -> Set<String>,
) : ConfigurableThreatDetector {
    override val id = "untrustedAccessibility"

    override fun check(config: Map<*, *>): DetectionResult {
        val stores = (config["androidStores"] as? List<*>).orEmpty() + GOOGLE_PLAY
        val trusted = TrustedApps(config["trustedAccessibilityApps"])
        return resultOf(
            readServices()
                .filter { !it.isSystemApp }
                .filter { app ->
                    !trusted.contains(app.packageName) { readCertificates(app.packageName) }
                }
                .filter { readInstaller(it.packageName) !in stores }
                .map { "app:${it.packageName}" }
                .distinct(),
        )
    }

    companion object {
        private const val GOOGLE_PLAY = "com.android.vending"

        fun enabledServices(context: Context): List<EnabledService> =
            (context.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager)
                .getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                .map {
                    val app = it.resolveInfo.serviceInfo.applicationInfo
                    EnabledService(app.packageName, app.flags and ApplicationInfo.FLAG_SYSTEM != 0)
                }
                // The app can have a service of its own.
                .filter { it.packageName != context.packageName }
    }
}
