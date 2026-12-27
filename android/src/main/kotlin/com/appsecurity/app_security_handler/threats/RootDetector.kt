package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector

/**
 * Looks for the traces that root tools leave behind.
 *
 * Tools that hide root can hide all of them, so [resultOf] nothing means only
 * that nothing was found.
 */
internal class RootDetector(
    private val probe: DeviceProbe,
    private val isInstalled: (String) -> Boolean,
    private val buildTags: String?,
) : ThreatDetector {
    override val id = "root"

    override fun check(): DetectionResult =
        resultOf(
            buildList {
                PATHS.filter(probe::exists).forEach {
                    add("file:$it")
                }
                ROOT_APPS.filter(isInstalled).forEach { add("app:$it") }
                // A tool in the app can change the value that Java has.
                if (listOf(buildTags.orEmpty(), probe.property("ro.build.tags"))
                        .any { "test-keys" in it }
                ) {
                    add("build:test-keys")
                }
                if (probe.property("ro.debuggable") == "1") add("property:ro.debuggable")
                if (probe.property("ro.secure") == "0") add("property:ro.secure")
                if (probe.lines("/proc/self/mounts").orEmpty().any(::isRootMount)) add("mount")
                if (probe.lines("/proc/self/mounts").orEmpty().any(::hidesCertificates)) {
                    add("mount:cacerts")
                }
                // Only root can turn it off, and apps cannot read this while it is on.
                if (probe.lines("/sys/fs/selinux/enforce")?.firstOrNull() == "0") {
                    add("selinux:off")
                }
            },
        )

    private fun isRootMount(line: String): Boolean {
        val source = line.substringBefore(' ').lowercase()
        return source in ROOT_MOUNT_SOURCES || "/data/adb/" in line
    }

    /** Tools that read encrypted traffic put their own certificates over Android's. */
    private fun hidesCertificates(line: String): Boolean =
        line.split(' ').getOrNull(1) in CERTIFICATE_FOLDERS

    companion object {
        private val SU_FOLDERS =
            listOf(
                "/system/bin", "/system/xbin", "/sbin", "/su/bin", "/vendor/bin", "/odm/bin",
                "/product/bin", "/system_ext/bin", "/system/sd/xbin", "/system/bin/failsafe",
                "/data/local", "/data/local/bin", "/data/local/xbin", "/debug_ramdisk",
            )
        private val ROOT_FILES =
            listOf(
                "/system/app/Superuser.apk", "/system/app/SuperSU.apk", "/sbin/.magisk",
                "/debug_ramdisk/.magisk", "/system/bin/magisk", "/system/xbin/daemonsu",
            )

        val PATHS = SU_FOLDERS.map { "$it/su" } + ROOT_FILES

        /** Also listed under queries in the manifest, or Android hides them. */
        val ROOT_APPS =
            listOf(
                "com.topjohnwu.magisk", "io.github.vvb2060.magisk", "io.github.huskydg.magisk",
                "me.weishu.kernelsu", "com.rifsxd.ksunext", "me.bmax.apatch",
                "eu.chainfire.supersu", "com.koushikdutta.superuser",
                "com.noshufou.android.su", "com.thirdparty.superuser",
            )
        private val CERTIFICATE_FOLDERS =
            setOf("/system/etc/security/cacerts", "/apex/com.android.conscrypt/cacerts")
        private val ROOT_MOUNT_SOURCES = setOf("magisk", "ksu", "kernelsu", "apatch")
    }
}
