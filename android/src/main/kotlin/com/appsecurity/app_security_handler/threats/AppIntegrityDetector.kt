package com.appsecurity.app_security_handler.threats

import android.annotation.TargetApi
import android.content.pm.PackageManager
import android.os.Build
import android.util.Base64
import com.appsecurity.app_security_handler.detectors.DetectionResult
import java.security.MessageDigest

/** Compares the package name and signing certificate with the expected ones. */
internal class AppIntegrityDetector(
    private val packageName: String,
    private val readCertificateHashes: () -> Set<String>,
) : ConfigurableThreatDetector {
    override val id = "appIntegrity"

    override fun check(config: Map<*, *>): DetectionResult {
        val expectedPackage = config["androidPackageName"] as? String
        val expectedHashes =
            (config["androidCertificateHashes"] as? List<*>).orEmpty().filterIsInstance<String>()
        if (expectedPackage == null && expectedHashes.isEmpty()) return unknown("notConfigured")

        val hashes = if (expectedHashes.isEmpty()) emptySet() else readCertificateHashes()
        val findings =
            buildList {
                if (expectedPackage != null && expectedPackage != packageName) {
                    add("package:$packageName")
                }
                hashes.filter { it !in expectedHashes }.forEach { add("certificate:$it") }
            }
        return if (findings.isEmpty() && expectedHashes.isNotEmpty() && hashes.isEmpty()) {
            unknown()
        } else {
            resultOf(findings)
        }
    }

    companion object {
        fun certificateHashes(
            packageManager: PackageManager,
            packageName: String,
        ): Set<String> {
            val signatures =
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    currentSigners(packageManager, packageName)
                } else {
                    @Suppress("DEPRECATION")
                    packageManager
                        .getPackageInfo(packageName, PackageManager.GET_SIGNATURES).signatures
                }
            return signatures.orEmpty().map {
                val hash = MessageDigest.getInstance("SHA-256").digest(it.toByteArray())
                Base64.encodeToString(hash, Base64.NO_WRAP)
            }.toSet()
        }

        @TargetApi(Build.VERSION_CODES.P)
        private fun currentSigners(
            packageManager: PackageManager,
            packageName: String,
        ) = packageManager
            .getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            .signingInfo?.apkContentsSigners
    }
}
