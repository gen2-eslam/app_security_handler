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

    override fun check(): DetectionResult {
        val sources = Sources()
        val apps = sources.read(systemApps).orEmpty()
        val driver = sources.read(renderer).orEmpty().lowercase()
        val sensorNames = sources.read(sensors).orEmpty()
        fun property(name: String) = sources.read { probe.property(name) }.orEmpty()
        return sources.answer(
            (build.findings() + systemBuild(::property).findings()).distinct() +
                PROPERTIES.filter { property(it) == "1" }.map { "property:$it" } +
                FILES.filter { path -> sources.read { probe.exists(path) } == true }
                    .map { "file:$it" } +
                apps.filter { app -> APPS.any(app::startsWith) }.map { "app:$it" } +
                RENDERERS.filter { it in driver }.take(1).map { "renderer:$it" } +
                // The emulator of Android names its sensors like this, whatever the system
                // calls itself.
                listOf("sensor:goldfish").filter {
                    sensorNames.any { name -> name.startsWith("Goldfish ") }
                },
            probe.limitation,
        )
    }

    private fun systemBuild(property: (String) -> String) =
        BuildInfo(
            hardware = property("ro.hardware"),
            fingerprint = property("ro.build.fingerprint"),
            product = property("ro.product.name"),
            model = property("ro.product.model"),
            manufacturer = property("ro.product.manufacturer"),
            brand = property("ro.product.brand"),
            device = property("ro.product.device"),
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
