package com.appsecurity.app_security_handler.threats

import android.content.pm.PackageManager
import android.os.Build
import com.appsecurity.app_security_handler.detectors.DetectionResult

/** Checks that Google Play, or another store the developer trusts, installed the app. */
internal class UnofficialStoreDetector(
    private val readInstaller: () -> String?,
) : ConfigurableThreatDetector {
    override val id = "unofficialStore"

    override fun check(config: Map<*, *>): DetectionResult {
        val trusted = (config["androidStores"] as? List<*>).orEmpty() + GOOGLE_PLAY
        val installer = readInstaller()
        return resultOf(
            if (installer in trusted) emptyList() else listOf("installer:${installer ?: "none"}"),
        )
    }

    companion object {
        private const val GOOGLE_PLAY = "com.android.vending"

        fun installerOf(
            packageManager: PackageManager,
            packageName: String,
        ): String? =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                packageManager.getInstallSourceInfo(packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                packageManager.getInstallerPackageName(packageName)
            }
    }
}
