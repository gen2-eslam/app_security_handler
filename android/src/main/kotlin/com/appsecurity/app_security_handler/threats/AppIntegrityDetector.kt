package com.appsecurity.app_security_handler.threats

import android.annotation.TargetApi
import android.content.pm.PackageManager
import android.os.Build
import android.util.Base64
import com.appsecurity.app_security_handler.detectors.DetectionResult
import java.security.MessageDigest

/**
 * Compares the package name and signing certificate with the expected ones.
 *
 * [readFileHashes] reads the certificate from the APK itself, because a changed
 * copy of the app can make Android's answer look right. It has null for a file that
 * cannot be read.
 */
internal class AppIntegrityDetector(
    private val packageName: String,
    private val readFileHashes: () -> Set<String?>,
    private val readCertificateHashes: () -> Set<String>,
) : ConfigurableThreatDetector {
    override val id = "appIntegrity"

    override fun check(config: Map<*, *>): DetectionResult {
        val expectedPackage = config["androidPackageName"] as? String
        val expectedHashes =
            (config["androidCertificateHashes"] as? List<*>).orEmpty().filterIsInstance<String>()
        if (expectedPackage == null && expectedHashes.isEmpty()) return unknown("notConfigured")

        val hashes = if (expectedHashes.isEmpty()) emptySet() else readCertificateHashes()
        val fileHashes = if (expectedHashes.isEmpty()) emptySet() else readFileHashes()
        val findings =
            buildList {
                if (expectedPackage != null && expectedPackage != packageName) {
                    add("package:$packageName")
                }
                hashes.filter { it !in expectedHashes }.forEach { add("certificate:$it") }
                fileHashes.filterNotNull().filter { it !in expectedHashes }.forEach { add("apk:$it") }
            }
        return when {
            findings.isNotEmpty() || expectedHashes.isEmpty() -> resultOf(findings)
            hashes.isEmpty() -> unknown()
            // Android's answer alone is not enough.
            fileHashes.isEmpty() || null in fileHashes -> unknown("noApkCertificate")
            else -> resultOf(emptyList())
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
                hash(it.toByteArray())
            }.toSet()
        }

        /** The hashes of the APK files that this process runs, and null for an unreadable one. */
        fun fileHashes(
            probe: DeviceProbe,
            sourcePath: String,
            packageName: String,
        ): Set<String?> {
            val signature = ApkSignature(probe, Build.VERSION.SDK_INT)
            return apkPaths(probe.lines("/proc/self/maps").orEmpty(), sourcePath, packageName)
                .flatMap { path ->
                    signature.certificates(path).map(::hash).ifEmpty { listOf(null) }
                }.toSet()
        }

        /** Not only [sourcePath], because a hook can change that too. */
        fun apkPaths(
            maps: List<String>,
            sourcePath: String,
            packageName: String,
        ): Set<String> =
            maps.map { '/' + it.substringAfter('/', "") }.filter {
                it.startsWith("/data/app/") && it.endsWith("/base.apk") && "/$packageName-" in it
            }.toSet() + sourcePath

        private fun hash(certificate: ByteArray): String =
            Base64.encodeToString(
                MessageDigest.getInstance("SHA-256").digest(certificate),
                Base64.NO_WRAP,
            )

        @TargetApi(Build.VERSION_CODES.P)
        private fun currentSigners(
            packageManager: PackageManager,
            packageName: String,
        ) = packageManager
            .getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            .signingInfo?.apkContentsSigners
    }
}
