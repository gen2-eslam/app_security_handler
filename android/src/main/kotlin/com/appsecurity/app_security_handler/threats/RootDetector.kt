package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult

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
    private val searchPath: String? = System.getenv("PATH"),
) : ConfigurableThreatDetector {
    override val id = "root"

    override fun check(config: Map<*, *>): DetectionResult {
        // Systems that people build themselves can have these two without root.
        val acceptsCustomSystem = config["acceptCustomAndroidSystem"] == true
        val sources = Sources()
        val mounts = sources.read { probe.lines("/proc/self/mounts") }
        val mountInfo = sources.read { probe.lines("/proc/self/mountinfo") }
        fun property(name: String) = sources.read { probe.property(name) }.orEmpty()
        val findings =
            buildList {
                (PATHS + toolsIn(searchFolders())).distinct()
                    .filter { path -> sources.read { probe.exists(path) } == true }
                    .forEach { add("file:$it") }
                ROOT_APPS.filter { app -> sources.read { isInstalled(app) } == true }
                    .forEach { add("app:$it") }
                // A tool in the app can change the value that Java has.
                if (!acceptsCustomSystem &&
                    listOf(buildTags.orEmpty(), property("ro.build.tags"))
                        .any { "test-keys" in it }
                ) {
                    add("build:test-keys")
                }
                if (!acceptsCustomSystem && property("ro.debuggable") == "1") {
                    add("property:ro.debuggable")
                }
                if (property("ro.secure") == "0") add("property:ro.secure")
                // Android 14 hides the two above from apps, but not this one. With 0,
                // any computer can use adb without the user's permission.
                if (property("ro.adb.secure") == "0") add("property:ro.adb.secure")
                if (mounts.orEmpty().any(::isRootMount)) add("mount")
                if (mounts.orEmpty().any(::hidesCertificates)) add("mount:cacerts")
                if (mountInfo.orEmpty().any(::isWritableSystem)) add("mount:writable")
                if (mountInfo.orEmpty().any(::isModule)) add("mount:module")
                // Only root can turn it off, and apps cannot read this while it is on.
                val enforce = sources.read { probe.lines("/sys/fs/selinux/enforce") }
                if (enforce?.firstOrNull() == "0") add("selinux:off")
            }
        // Every app can read its own mounts, so without them something is wrong.
        val isIncomplete = mounts.isNullOrEmpty() || mountInfo.isNullOrEmpty()
        return sources.answer(findings, if (isIncomplete) "noMounts" else probe.limitation)
    }

    /** Where Android looks for commands. A maker or a root tool can add folders. */
    private fun searchFolders(): List<String> =
        searchPath.orEmpty().split(':').filter { it.startsWith("/") }.map { it.trimEnd('/') }

    private fun isRootMount(line: String): Boolean {
        val source = line.substringBefore(' ').lowercase()
        return source in ROOT_MOUNT_SOURCES || "/data/adb/" in line
    }

    /** Tools that read encrypted traffic put their own certificates over Android's. */
    private fun hidesCertificates(line: String): Boolean =
        line.split(' ').getOrNull(1) in CERTIFICATE_FOLDERS

    /**
     * Android mounts its own folders read-only, and only root can change that.
     *
     * Only the options of the file system count. They are the same for all apps, and nobody can
     * write if they say read-only. The options of a mount can still say read-only in this app
     * after root changed it elsewhere, or say writable when the file system is not.
     */
    private fun isWritableSystem(line: String): Boolean {
        val mount = line.substringBefore(" - ").split(' ')
        // The type, the source and the options of the file system.
        val system = line.substringAfter(" - ", "").split(' ')
        // The kernel's own first folder is a rootfs, which the system is mounted over.
        if (mount.size < 6 || system.size < 3 || system[0] == "rootfs") return false
        return mount[4] in SYSTEM_FOLDERS && "rw" in system.last().split(',')
    }

    /**
     * A file of a module, such as those of Magisk and KernelSU, mounted over the system.
     *
     * Only this list has the folder that a mount comes from, inside its own volume. For
     * /data/adb/modules that starts without "/data".
     */
    private fun isModule(line: String): Boolean =
        line.split(' ').getOrNull(3).orEmpty().startsWith("/adb/modules/")

    companion object {
        private val SU_FOLDERS =
            listOf(
                "/system/bin", "/system/xbin", "/sbin", "/su/bin", "/vendor/bin", "/odm/bin",
                "/product/bin", "/system_ext/bin", "/system/sd/xbin", "/system/bin/failsafe",
                "/system/bin/.ext", "/system/usr/we-need-root",
                "/data/local", "/data/local/bin", "/data/local/xbin", "/debug_ramdisk",
            )
        private val ROOT_FILES =
            listOf(
                "/system/app/Superuser.apk", "/system/app/SuperSU.apk", "/sbin/.magisk",
                "/debug_ramdisk/.magisk", "/system/xbin/daemonsu",
            )

        val PATHS = toolsIn(SU_FOLDERS) + ROOT_FILES

        private fun toolsIn(folders: List<String>) =
            folders.flatMap { listOf("$it/su", "$it/magisk") }

        /** Also listed under queries in the manifest, or Android hides them. */
        val ROOT_APPS =
            listOf(
                "com.topjohnwu.magisk", "io.github.vvb2060.magisk", "io.github.huskydg.magisk",
                "me.weishu.kernelsu", "com.rifsxd.ksunext", "me.bmax.apatch",
                "com.sukisu.ultra", "com.sukisu.nova", "com.resukisu.resukisu",
                "eu.chainfire.supersu", "com.koushikdutta.superuser",
                "com.noshufou.android.su", "com.thirdparty.superuser",
            )
        private val CERTIFICATE_FOLDERS =
            setOf("/system/etc/security/cacerts", "/apex/com.android.conscrypt/cacerts")

        /** Since Android 10, the system is usually mounted at "/" itself. */
        private val SYSTEM_FOLDERS =
            setOf(
                "/", "/system", "/system/bin", "/system/xbin", "/system_ext", "/product",
                "/vendor", "/vendor/bin", "/odm", "/sbin", "/etc",
            )
        private val ROOT_MOUNT_SOURCES = setOf("magisk", "ksu", "kernelsu", "apatch")
    }
}
