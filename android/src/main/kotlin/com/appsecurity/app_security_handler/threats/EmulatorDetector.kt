package com.appsecurity.app_security_handler.threats

import android.os.Build
import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector

/**
 * Finds an emulator by the names it gives its hardware and by its own files.
 *
 * A tool in the app can change the names in [Build], so the system properties that
 * they come from are checked too.
 */
internal class EmulatorDetector(
    private val probe: DeviceProbe,
    private val build: BuildInfo = BuildInfo(),
) : ThreatDetector {
    data class BuildInfo(
        val hardware: String = Build.HARDWARE.orEmpty(),
        val fingerprint: String = Build.FINGERPRINT.orEmpty(),
        val product: String = Build.PRODUCT.orEmpty(),
        val model: String = Build.MODEL.orEmpty(),
        val manufacturer: String = Build.MANUFACTURER.orEmpty(),
    ) {
        fun findings(): List<String> =
            buildList {
                if (hardware.lowercase() in HARDWARE) add("hardware:$hardware")
                if (fingerprint.startsWith("generic/") ||
                    fingerprint.contains("/emulator") ||
                    fingerprint.contains("vbox86p")
                ) {
                    add("fingerprint")
                }
                if (PRODUCTS.any { product.startsWith(it) }) add("product:$product")
                if (model.contains("Android SDK built for") || model == "Emulator") {
                    add("model:$model")
                }
                if (manufacturer.contains("Genymotion")) add("manufacturer")
            }
    }

    override val id = "emulator"

    override fun check(): DetectionResult =
        resultOf(
            (build.findings() + systemBuild().findings()).distinct() +
                PROPERTIES.filter { probe.property(it) == "1" }.map { "property:$it" } +
                FILES.filter(probe::exists).map { "file:$it" },
        )

    private fun systemBuild() =
        BuildInfo(
            hardware = probe.property("ro.hardware"),
            fingerprint = probe.property("ro.build.fingerprint"),
            product = probe.property("ro.product.name"),
            model = probe.property("ro.product.model"),
            manufacturer = probe.property("ro.product.manufacturer"),
        )

    private companion object {
        val HARDWARE = setOf("goldfish", "ranchu", "vbox86", "nox", "ttvm_x86", "cutf_cvm")
        val PRODUCTS = listOf("sdk_gphone", "sdk_google", "google_sdk", "vbox86p", "sdk_x86")
        val PROPERTIES = listOf("ro.kernel.qemu", "ro.boot.qemu")
        val FILES =
            listOf(
                "/dev/qemu_pipe", "/dev/goldfish_pipe", "/dev/socket/genyd",
                "/dev/socket/baseband_genyd", "/system/bin/nox-prop", "/system/bin/ldinit",
            )
    }
}
