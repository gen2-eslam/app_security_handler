package com.appsecurity.app_security_handler.threats

import android.os.Build
import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector

/**
 * Finds an emulator by the names it gives its hardware, by its own files and apps,
 * and by its graphics driver and sensors.
 *
 * A tool in the app can change the names in [Build], so the system properties that
 * they come from are checked too.
 */
internal class EmulatorDetector(
    private val probe: DeviceProbe,
    private val build: BuildInfo = BuildInfo(),
    private val systemApps: () -> List<String> = { emptyList() },
    private val renderer: () -> String = { "" },
    private val sensors: () -> List<String> = { emptyList() },
) : ThreatDetector {
    data class BuildInfo(
        val hardware: String = Build.HARDWARE.orEmpty(),
        val fingerprint: String = Build.FINGERPRINT.orEmpty(),
        val product: String = Build.PRODUCT.orEmpty(),
        val model: String = Build.MODEL.orEmpty(),
        val manufacturer: String = Build.MANUFACTURER.orEmpty(),
        val brand: String = Build.BRAND.orEmpty(),
        val device: String = Build.DEVICE.orEmpty(),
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
                if (product == "sdk" || PRODUCTS.any { product.startsWith(it) }) {
                    add("product:$product")
                }
                if (model.contains("Android SDK built for") || model == "Emulator") {
                    add("model:$model")
                }
                if (manufacturer.contains("Genymotion")) add("manufacturer")
                // Some real devices have only one of the two.
                if (brand.startsWith("generic") && device.startsWith("generic")) {
                    add("device:$device")
                }
                // Google Play Games on PC. A real Honor phone is called kiwi too.
                if (model == "HPE device" && product.startsWith("kiwi_")) {
                    add("playGames:$product")
                }
            }
    }

    override val id = "emulator"

    override fun check(): DetectionResult =
        resultOf(
            (build.findings() + systemBuild().findings()).distinct() +
                PROPERTIES.filter { probe.property(it) == "1" }.map { "property:$it" } +
                FILES.filter(probe::exists).map { "file:$it" } +
                systemApps().filter { app -> APPS.any(app::startsWith) }.map { "app:$it" } +
                rendererFindings() + sensorFindings(),
        )

    private fun rendererFindings(): List<String> {
        val name = orElse("", renderer).lowercase()
        return RENDERERS.filter { it in name }.take(1).map { "renderer:$it" }
    }

    /** The emulator of Android names its sensors like this, whatever the system calls itself. */
    private fun sensorFindings(): List<String> =
        if (orElse(emptyList(), sensors).any { it.startsWith("Goldfish ") }) {
            listOf("sensor:goldfish")
        } else {
            emptyList()
        }

    /** The other signs still count if a driver fails. */
    private fun <T> orElse(
        default: T,
        read: () -> T,
    ): T =
        try {
            read()
        } catch (_: RuntimeException) {
            default
        }

    private fun systemBuild() =
        BuildInfo(
            hardware = probe.property("ro.hardware"),
            fingerprint = probe.property("ro.build.fingerprint"),
            product = probe.property("ro.product.name"),
            model = probe.property("ro.product.model"),
            manufacturer = probe.property("ro.product.manufacturer"),
            brand = probe.property("ro.product.brand"),
            device = probe.property("ro.product.device"),
        )

    private companion object {
        val HARDWARE = setOf("goldfish", "ranchu", "vbox86", "nox", "ttvm_x86", "cutf_cvm")
        val PRODUCTS = listOf("sdk_gphone", "sdk_google", "google_sdk", "vbox86p", "sdk_x86")

        /** Only counted when they came with the system. BlueStacks also had apps for phones. */
        val APPS =
            listOf(
                "com.bluestacks.", "com.bignox.", "com.microvirt.", "com.ldmnq.", "com.vphone.",
                "cn.itools.", "com.google.android.launcher.layouts.genymotion",
            )

        /**
         * Drivers that draw on the processor or on the graphics card of a computer.
         * Without Mesa, virgl and Intel, because Chromebooks have those too.
         */
        val RENDERERS =
            listOf(
                "android emulator", "swiftshader", "llvmpipe", "bluestacks", "virtualbox",
                "vmware", "geforce",
            )
        val PROPERTIES = listOf("ro.kernel.qemu", "ro.boot.qemu")
        val FILES =
            listOf(
                "/dev/qemu_pipe", "/dev/goldfish_pipe", "/dev/socket/genyd",
                "/dev/socket/baseband_genyd", "/system/bin/nox-prop", "/system/bin/ldinit",
            )
    }
}
