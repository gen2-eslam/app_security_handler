package com.appsecurity.app_security_handler.threats

import android.os.Build
import com.appsecurity.app_security_handler.detectors.DetectionResult

/** Compares Android and its security update with the minimum the developer wants. */
internal class OutdatedSystemDetector(
    private val sdkInt: Int = Build.VERSION.SDK_INT,
    private val securityPatch: String = Build.VERSION.SECURITY_PATCH.orEmpty(),
) : ConfigurableThreatDetector {
    override val id = "outdatedSystem"

    override fun check(config: Map<*, *>): DetectionResult {
        val minimumSdk = (config["minimumAndroidSdk"] as? Number)?.toInt()
        val minimumPatch = config["minimumAndroidSecurityPatch"] as? String
        if (minimumSdk == null && minimumPatch == null) return unknown("notConfigured")

        val knowsPatch = DATE.matches(securityPatch)
        val findings =
            buildList {
                if (minimumSdk != null && sdkInt < minimumSdk) add("sdk:$sdkInt")
                // Dates in this form sort as text.
                if (minimumPatch != null && knowsPatch && securityPatch < minimumPatch) {
                    add("securityPatch:$securityPatch")
                }
            }
        return if (findings.isEmpty() && minimumPatch != null && !knowsPatch) {
            unknown("noSecurityPatch")
        } else {
            resultOf(findings)
        }
    }

    private companion object {
        val DATE = Regex("\\d{4}-\\d{2}-\\d{2}")
    }
}
