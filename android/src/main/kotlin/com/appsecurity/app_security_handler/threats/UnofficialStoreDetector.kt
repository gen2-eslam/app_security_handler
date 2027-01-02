package com.appsecurity.app_security_handler.threats

import android.content.pm.PackageManager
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

        /** What ADB installs with. */
        private const val SHELL = "com.android.shell"

        /**
         * What installed an app, or null.
         *
         * A computer can name any store as the installer with ADB, but Android still knows that
         * ADB started it. Another app that installs cannot name a store that it is not.
         */
        fun installerOf(
            packageManager: PackageManager,
            packageName: String,
        ): String? {
            val source = packageManager.getInstallSourceInfo(packageName)
            val installer = source.installingPackageName ?: return null
            return if (source.initiatingPackageName == SHELL) SHELL else installer
        }
    }
}
