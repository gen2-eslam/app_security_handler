package com.appsecurity.app_security_handler.threats

import android.os.Build
import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector

/** Finds an emulator by the names it gives its hardware and by its own files. */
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
    )

    override val id = "emulator"

    override fun check(): DetectionResult =
        resultOf(
            buildList {
                if (build.hardware.lowercase() in HARDWARE) add("hardware:${build.hardware}")
                if (build.fingerprint.startsWith("generic/") ||
                    build.fingerprint.contains("/emulator") ||
                    build.fingerprint.contains("vbox86p")
                ) {
                    add("fingerprint")
                }
                if (PRODUCTS.any { build.product.startsWith(it) }) add("product:${build.product}")
                if (build.model.contains("Android SDK built for") || build.model == "Emulator") {
                    add("model:${build.model}")
                }
                if (build.manufacturer.contains("Genymotion")) add("manufacturer")
                PROPERTIES.filter { probe.property(it) == "1" }.forEach { add("property:$it") }
                FILES.filter(probe::exists).forEach { add("file:$it") }
            },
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
