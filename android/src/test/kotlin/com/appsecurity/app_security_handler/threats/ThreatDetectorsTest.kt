package com.appsecurity.app_security_handler.threats

import android.content.SharedPreferences
import android.content.pm.InstallSourceInfo
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.DetectionState.ACTIVE
import com.appsecurity.app_security_handler.detectors.DetectionState.INACTIVE
import com.appsecurity.app_security_handler.detectors.DetectionState.UNKNOWN
import com.appsecurity.app_security_handler.detectors.ThreatDetector
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyString
import org.mockito.ArgumentMatchers.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

private class FakeProbe(
    private val files: Set<String> = emptySet(),
    private val contents: Map<String, List<String>> = CLEAN,
    private val threads: List<String> = emptyList(),
    private val properties: Map<String, String> = emptyMap(),
    private val openPort: Int? = null,
    private val classes: Set<String> = emptySet(),
    private val openFiles: List<String> = listOf("/dev/null"),
    private val code: CodeCheck? = CodeCheck(emptyList()),
    private val changedFunctions: List<String> = emptyList(),
    private val differentAnswers: List<String> = emptyList(),
    private val libraryInMemory: Boolean = false,
    private val threadIds: List<String> = listOf("11"),
    private val broken: Set<String> = emptySet(),
    override val isDirect: Boolean = true,
) : DeviceProbe() {
    override fun exists(path: String) = (path in files).also { fail("exists") }

    /** For the sources that a test wants to fail. */
    private fun fail(source: String) {
        if (source in broken) throw UnsatisfiedLinkError()
    }

    override fun lines(path: String) = contents[path].also { fail(path) }

    override fun threadNames() = threads.also { fail("threads") }

    override fun threadIds() = threadIds

    override fun hasLibraryInMemory() = libraryInMemory

    override fun property(name: String) = properties[name].orEmpty().also { fail("property") }

    override fun isLocalPortOpen(port: Int) = port == openPort

    override fun hasClass(name: String) = name in classes

    override fun openFiles() = openFiles.also { fail("files") }

    override fun checkCode() = code.also { fail("code") }

    override fun changedFunctions() = changedFunctions.also { fail("functions") }

    override fun differentAnswers() = differentAnswers.also { fail("answers") }

    companion object {
        val CLEAN =
            mapOf(
                "/proc/self/maps" to listOf("7f0-7f1 r-xp 0 fe:00 1 /system/lib64/libc.so"),
                "/proc/self/status" to listOf("Name:\tapp", "TracerPid:\t0"),
                "/proc/self/mounts" to listOf("/dev/block/dm-0 / ext4 ro 0 0"),
                "/proc/self/mountinfo" to
                    listOf("21 1 253:0 / / ro - ext4 /dev/block/dm-0 ro,seclabel"),
            )
    }
}

internal class ThreatDetectorsTest {
    private fun detected(vararg details: String) = DetectionResult(ACTIVE, details.toList())

    private val clean = DetectionResult(INACTIVE)

    private fun root(
        probe: DeviceProbe = FakeProbe(),
        installed: Set<String> = emptySet(),
        tags: String? = "release-keys",
        searchPath: String? = null,
    ) = RootDetector(probe, installed::contains, tags, searchPath).check()

    @Test
    fun `root tools are found in the folders of PATH`() {
        fun check(
            file: String,
            searchPath: String?,
        ) = root(FakeProbe(files = setOf(file)), searchPath = searchPath)
        val path = "/system/bin:/vendor/xbin/:/apex/tool/bin"
        for (file in listOf("/vendor/xbin/su", "/apex/tool/bin/su", "/apex/tool/bin/magisk")) {
            assertEquals(detected("file:$file"), check(file, path))
            assertEquals(clean, check(file, null))
        }
        // Also in the fixed list, but reported once.
        assertEquals(detected("file:/system/bin/su"), check("/system/bin/su", path))
        // Empty and relative folders depend on where the app runs.
        assertEquals(clean, check("/su", ":bin:"))
        assertEquals(clean, check("bin/su", ":bin:"))
    }

    @Test
    fun `the magisk file is found in every folder of su`() {
        for (folder in listOf("/system/bin", "/debug_ramdisk", "/sbin", "/system_ext/bin", "/data/local/bin")) {
            assertEquals(
                detected("file:$folder/magisk"),
                root(FakeProbe(files = setOf("$folder/magisk"))),
            )
        }
    }

    @Test
    fun `root is found when a system folder is writable`() {
        fun check(vararg lines: String) =
            root(
                FakeProbe(
                    contents = FakeProbe.CLEAN + ("/proc/self/mountinfo" to lines.toList()),
                ),
            )
        for (line in listOf(
            "21 1 253:0 / / rw,relatime master:1 - ext4 /dev/block/dm-0 rw,seclabel",
            // After "adb remount", as an app sees it.
            "23 21 0:40 / /system ro,noatime master:9 - overlay overlay rw,seclabel,lowerdir=/system",
        )) {
            assertEquals(detected("mount:writable"), check(line))
        }
        assertEquals(
            clean,
            check(
                "1 1 0:2 / / rw - rootfs rootfs rw,seclabel",
                "21 1 253:0 / / ro,relatime master:1 - ext4 /dev/block/dm-0 ro,seclabel,errors=rw",
                "30 21 253:9 / /data rw,nosuid shared:5 - f2fs /dev/block/dm-9 rw,seclabel",
                "31 21 0:20 / /apex rw,nosuid - tmpfs tmpfs rw,seclabel",
                "32 21 0:21 / /system/other rw - tmpfs tmpfs rw",
                "33 21 0:22 / /system rw",
                // Nobody can write to a file system that is read-only itself.
                "34 21 253:4 / /vendor rw,relatime - ext4 /dev/block/dm-4 ro,seclabel",
                "",
            ),
        )
    }

    @Test
    fun `an app can accept a system that people build themselves`() {
        val accepts = mapOf("acceptCustomAndroidSystem" to true)

        fun check(
            config: Map<String, Any>,
            files: Set<String> = emptySet(),
            debuggable: String = "1",
        ) = RootDetector(
            FakeProbe(files = files, properties = mapOf("ro.debuggable" to debuggable)),
            { false }, "test-keys", null,
        ).check(config)
        assertEquals(detected("build:test-keys", "property:ro.debuggable"), check(emptyMap()))
        assertEquals(clean, check(accepts))
        // Everything else still counts.
        assertEquals(detected("file:/sbin/su"), check(accepts, setOf("/sbin/su")))
        val openAdb = FakeProbe(properties = mapOf("ro.adb.secure" to "0"))
        assertEquals(
            detected("property:ro.adb.secure"),
            RootDetector(openAdb, { false }, "test-keys", null).check(accepts),
        )
    }

    @Test
    fun `the manifest lets the app see every root app`() {
        val manifest = java.io.File("src/main/AndroidManifest.xml").readText()
        for (app in RootDetector.ROOT_APPS) {
            assertEquals(true, "<package android:name=\"$app\" />" in manifest, app)
        }
    }

    @Test
    fun `a source that fails hides nothing and is no good answer`() {
        val failed = unknown("error:UnsatisfiedLinkError")
        for (source in listOf("/proc/self/maps", "threads", "files", "code", "functions", "answers")) {
            assertEquals(failed, HookDetector(FakeProbe(broken = setOf(source))).check(), source)
            assertEquals(
                detected("port:27042"),
                HookDetector(FakeProbe(broken = setOf(source), openPort = 27042)).check(),
                source,
            )
        }
        val brokenApps = { _: String -> throw UnsatisfiedLinkError() }
        assertEquals(failed, RootDetector(FakeProbe(), brokenApps, null, null).check())
        assertEquals(
            detected("file:/sbin/su"),
            RootDetector(FakeProbe(files = setOf("/sbin/su")), brokenApps, null, null).check(),
        )
        for (source in listOf("exists", "property", "/sys/fs/selinux/enforce")) {
            val probe = FakeProbe(broken = setOf(source))
            assertEquals(failed, RootDetector(probe, { false }, null, null).check(), source)
            assertEquals(
                detected("app:com.topjohnwu.magisk"),
                RootDetector(probe, { it == "com.topjohnwu.magisk" }, null, null).check(),
                source,
            )
        }
        val pixel = EmulatorDetector.BuildInfo("", "", "", "", "", "", "")
        for (source in listOf("exists", "property")) {
            val probe = FakeProbe(broken = setOf(source))
            assertEquals(failed, EmulatorDetector(probe, pixel).check(), source)
            assertEquals(
                detected("renderer:swiftshader"),
                EmulatorDetector(probe, pixel, renderer = { "SwiftShader" }).check(),
                source,
            )
        }
        assertEquals(unknown("noThreads"), HookDetector(FakeProbe(threadIds = emptyList())).check())
        assertEquals(unknown("noOpenFiles"), HookDetector(FakeProbe(openFiles = emptyList())).check())
        val config = mapOf("androidCertificateHashes" to listOf("good"))
        val fails = { throw UnsatisfiedLinkError() }
        assertEquals(detected("apk:bad"), AppIntegrityDetector("a", { setOf("bad") }, fails).check(config))
        assertEquals(
            detected("certificate:bad"),
            AppIntegrityDetector("a", fails, { setOf("bad") }).check(config),
        )
        assertEquals(failed, AppIntegrityDetector("a", { setOf("good") }, fails).check(config))
        assertEquals(failed, AppIntegrityDetector("a", fails, { setOf("good") }).check(config))
    }

    @Test
    fun `an app on an added card is treated like any other`() {
        val folder = "/mnt/expand/57f8f4bc-abf4/app/~~xlSpDa==/com.app-Q=="
        fun check(file: String) =
            HookDetector(
                FakeProbe(
                    contents =
                        mapOf("/proc/self/maps" to listOf("7f0-7f1 r-xp 0 fe:00 1 $folder/$file")),
                ),
            ).check()
        assertEquals(clean, check("lib/arm64/libapp.so"))
        assertEquals(detected("library:frida"), check("lib/arm64/libfrida-gadget.so"))
        assertEquals(
            setOf("$folder/base.apk", "/data/app/x/base.apk"),
            AppIntegrityDetector.apkPaths(
                listOf("7f0-7f1 r--p 0 fe:00 1 $folder/base.apk", "7f0-7f1 r--p 0 fe:00 1 /mnt/expand/base.apk"),
                "/data/app/x/base.apk", "com.app",
            ),
        )
    }

    @Test
    fun `root is found by the files of a module`() {
        fun check(line: String) =
            root(
                FakeProbe(contents = FakeProbe.CLEAN + ("/proc/self/mountinfo" to listOf(line))),
            )
        assertEquals(
            detected("mount:module"),
            check(
                "90 21 253:9 /adb/modules/hosts/system/etc/hosts /system/etc/hosts ro,relatime " +
                    "- f2fs /dev/block/dm-9 rw,seclabel",
            ),
        )
        for (line in listOf(
            "91 21 253:9 /media/0/adb/modules/a /mnt/a rw - f2fs /dev/block/dm-9 rw",
            "92 21 253:9 /adb/modules.txt /mnt/a rw - f2fs /dev/block/dm-9 rw",
            "93 21 253:9 / /data rw - f2fs /dev/block/dm-9 rw", "94",
        )) {
            assertEquals(clean, check(line), line)
        }
    }

    @Test
    fun `root is found by each trace`() {
        assertEquals(clean, root())
        assertEquals(detected("file:/sbin/su"), root(FakeProbe(files = setOf("/sbin/su"))))
        assertEquals(
            detected("app:com.topjohnwu.magisk"),
            root(installed = setOf("com.topjohnwu.magisk")),
        )
        assertEquals(detected("build:test-keys"), root(tags = "test-keys"))
        assertEquals(
            detected("property:ro.debuggable"),
            root(FakeProbe(properties = mapOf("ro.debuggable" to "1", "ro.secure" to "1"))),
        )
        for (mount in listOf("magisk /system/bin tmpfs ro 0 0", "/dev/x /data/adb/modules ext4 rw 0 0", "overlay /system/app overlay ro,lowerdir=/data/adb/modules/x 0 0")) {
            assertEquals(
                detected("mount"),
                root(FakeProbe(contents = mapOf("/proc/self/mounts" to listOf(mount)))),
            )
        }
    }

    @Test
    fun `root is unknown when the mounts cannot be read`() {
        for (file in listOf("/proc/self/mounts", "/proc/self/mountinfo")) {
            for (contents in listOf(FakeProbe.CLEAN - file, FakeProbe.CLEAN + (file to listOf()))) {
                assertEquals(
                    DetectionResult(UNKNOWN, listOf("noMounts")),
                    root(FakeProbe(contents = contents)),
                )
                // Another sign is still enough.
                assertEquals(
                    detected("file:/sbin/su"),
                    root(FakeProbe(files = setOf("/sbin/su"), contents = contents)),
                )
            }
        }
    }

    @Test
    fun `root is found when the build tags were changed in Java only`() {
        fun check(tags: String) =
            root(FakeProbe(properties = mapOf("ro.build.tags" to tags)), tags = "release-keys")
        assertEquals(detected("build:test-keys"), check("test-keys"))
        assertEquals(clean, check("release-keys"))
    }

    @Test
    fun `root is found when adb needs no permission`() {
        fun check(value: String) =
            root(FakeProbe(properties = mapOf("ro.adb.secure" to value)))
        assertEquals(detected("property:ro.adb.secure"), check("0"))
        assertEquals(clean, check("1"))
        // Not there, or hidden from apps.
        assertEquals(clean, check(""))
    }

    @Test
    fun `root is found when SELinux is off`() {
        fun check(value: String) =
            root(
                FakeProbe(
                    contents = FakeProbe.CLEAN + ("/sys/fs/selinux/enforce" to listOf(value)),
                ),
            )
        assertEquals(detected("selinux:off"), check("0"))
        assertEquals(clean, check("1"))
    }

    @Test
    fun `hooks without a known name are found in the code and the open files`() {
        assertEquals(
            detected("code:libc.so", "code:libart.so"),
            HookDetector(FakeProbe(code = CodeCheck(listOf("libc.so", "libart.so")))).check(),
        )
        assertEquals(
            detected("pipe"),
            HookDetector(FakeProbe(openFiles = listOf("/data/local/tmp/re.frida/linjector-1"))).check(),
        )
        assertEquals(
            detected("table:libart.so"),
            HookDetector(FakeProbe(changedFunctions = listOf("table:libart.so"))).check(),
        )
        assertEquals(
            detected("answer:File.exists"),
            HookDetector(FakeProbe(differentAnswers = listOf("answer:File.exists"))).check(),
        )
        assertEquals(
            detected("library:memory"),
            HookDetector(FakeProbe(libraryInMemory = true)).check(),
        )
        assertEquals(UNKNOWN, HookDetector(FakeProbe(code = null)).check().state)
    }

    @Test
    fun `hooks are unknown when important code could not be compared`() {
        val unchecked = listOf("libc.so", "libart.so")
        assertEquals(
            unknown("uncheckedCode:libc.so"),
            HookDetector(FakeProbe(code = CodeCheck(emptyList(), unchecked))).check(),
        )
        assertEquals(
            detected("code:libapp.so"),
            HookDetector(FakeProbe(code = CodeCheck(listOf("libapp.so"), unchecked))).check(),
        )
    }

    @Test
    fun `the methods that every result goes through are watched`() {
        val names = NativeProbe.ownMethods().map { "${it.declaringClass.simpleName}.${it.name}" }
        for (name in listOf(
            "ThreatChecks.check", "ThreatChannel.handle", "DetectionResult.toMap",
            "HookDetector.check", "NativeProbe.nativeExists",
        )) {
            assertTrue(name in names, name)
        }
    }

    @Test
    fun `root is found by certificates mounted over those of Android`() {
        fun check(line: String) =
            root(FakeProbe(contents = FakeProbe.CLEAN + ("/proc/self/mounts" to listOf(line))))
        val options = "tmpfs rw,seclabel,relatime 0 0"
        assertEquals(
            detected("mount:cacerts"),
            check("tmpfs /system/etc/security/cacerts $options"),
        )
        assertEquals(clean, check("tmpfs /apex $options"))
    }

    @Test
    fun `hooks are found in libraries, threads, classes and the Frida port`() {
        fun check(probe: DeviceProbe) = HookDetector(probe).check()
        assertEquals(clean, check(FakeProbe()))
        assertEquals(
            detected("library:frida"),
            check(
                FakeProbe(
                    contents =
                        mapOf(
                            "/proc/self/maps" to
                                listOf("7f0-7f1 r-xp 0 00:01 9 /memfd:frida-agent-64.so (deleted)"),
                        ),
                ),
            ),
        )
        fun maps(path: String) =
            FakeProbe(contents = mapOf("/proc/self/maps" to listOf("7f0-7f1 r-xp 0 fe:00 1 $path")))
        assertEquals(clean, check(maps("/data/app/~~xlSpDa==/com.app-Q==/lib/arm64/libapp.so")))
        assertEquals(
            detected("library:frida"),
            check(maps("/data/app/~~x==/com.app-Q==/lib/arm64/libfrida-gadget.so")),
        )
        assertEquals(detected("thread:gum-js-loop"), check(FakeProbe(threads = listOf("gum-js-loop"))))
        assertEquals(
            detected("class:de.robv.android.xposed.XposedBridge"),
            check(FakeProbe(classes = setOf("de.robv.android.xposed.XposedBridge"))),
        )
        assertEquals(detected("port:27042"), check(FakeProbe(openPort = 27042)))
        assertEquals(UNKNOWN, check(FakeProbe(contents = emptyMap())).state)
    }

    @Test
    fun `debugger is found by Java, by tracer and by the debuggable flag`() {
        fun check(
            tracer: String? = "0",
            debuggable: Boolean = false,
            java: Boolean = false,
        ) = DebuggerDetector(
            FakeProbe(
                contents =
                    if (tracer == null) {
                        emptyMap()
                    } else {
                        mapOf("/proc/self/status" to listOf("TracerPid:\t$tracer"))
                    },
            ),
            debuggable,
            pause = {},
        ) { java }.check()
        assertEquals(clean, check())
        assertEquals(detected("java"), check(java = true))
        assertEquals(detected("native"), check(tracer = "4321"))
        assertEquals(detected("debuggable"), check(debuggable = true))
        assertEquals(unknown("noStatus"), check(tracer = null))
        val noThreads = FakeProbe(threadIds = emptyList())
        assertEquals(unknown("noThreads"), DebuggerDetector(noThreads, false) { false }.check())
        assertEquals(detected("java"), DebuggerDetector(noThreads, false) { true }.check())
    }

    @Test
    fun `debugger is found on any thread, but not if it is gone at once`() {
        val clean = FakeProbe.CLEAN + ("/proc/self/task/11/status" to listOf("TracerPid:\t0"))
        val traced = clean + ("/proc/self/task/12/status" to listOf("TracerPid:\t4321"))

        // Thread 13 has just ended.
        fun probe(contents: Map<String, List<String>>) =
            FakeProbe(contents = contents, threadIds = listOf("11", "12", "13"))

        fun check(vararg states: Map<String, List<String>>): DetectionResult {
            var now = 0
            val changing =
                object : DeviceProbe() {
                    override val isDirect = true

                    override fun lines(path: String) = probe(states[now]).lines(path)

                    override fun threadIds() = probe(states[now]).threadIds()
                }
            return DebuggerDetector(changing, false, pause = { now++ }) { false }.check()
        }
        assertEquals(this.clean, check(clean))
        assertEquals(detected("native"), check(traced, traced))
        assertEquals(this.clean, check(traced, clean))
    }

    @Test
    fun `emulator is found by its sensors`() {
        val phone =
            EmulatorDetector.BuildInfo(
                "qcom", "maker/phone:16/x/1:user/release-keys", "phone", "Phone 1", "Maker",
                "maker", "phone",
            )

        fun check(sensors: () -> List<String>) =
            EmulatorDetector(FakeProbe(), phone, sensors = sensors).check()
        assertEquals(
            detected("sensor:goldfish"),
            check { listOf("Goldfish 3-axis Accelerometer", "Goldfish 3-axis Gyroscope") },
        )
        assertEquals(clean, check { listOf("LSM6DSO Accelerometer", "Game Rotation Vector Sensor") })
        assertEquals(unknown("error:IllegalStateException"), check { throw IllegalStateException() })
    }

    @Test
    fun `emulator is told apart from a phone`() {
        val pixel =
            EmulatorDetector.BuildInfo(
                "tensor", "google/panther/panther:16/x/1:user/release-keys", "panther", "Pixel 7",
                "Google",
            )
        assertEquals(clean, EmulatorDetector(FakeProbe(), pixel).check())
        assertEquals(
            detected("hardware:ranchu"),
            EmulatorDetector(FakeProbe(), pixel.copy(hardware = "ranchu")).check(),
        )
        assertEquals(
            detected("property:ro.boot.qemu"),
            EmulatorDetector(FakeProbe(properties = mapOf("ro.boot.qemu" to "1")), pixel).check(),
        )
    }

    @Test
    fun `emulator is found by its older names`() {
        val phone =
            EmulatorDetector.BuildInfo(
                "qcom", "maker/phone:16/x/1:user/release-keys", "phone", "Phone 1", "Maker",
                "maker", "phone",
            )

        fun check(build: EmulatorDetector.BuildInfo) = EmulatorDetector(FakeProbe(), build).check()
        assertEquals(clean, check(phone))
        assertEquals(detected("product:sdk"), check(phone.copy(product = "sdk")))
        assertEquals(clean, check(phone.copy(product = "sdkphone")))
        assertEquals(
            detected("device:generic_x86"),
            check(phone.copy(brand = "generic", device = "generic_x86")),
        )
        // Some real devices have only one of the two.
        assertEquals(clean, check(phone.copy(brand = "generic")))
        assertEquals(clean, check(phone.copy(device = "generic")))
        val system = mapOf("ro.product.brand" to "generic", "ro.product.device" to "generic")
        assertEquals(
            detected("device:generic"),
            EmulatorDetector(FakeProbe(properties = system), phone).check(),
        )
    }

    @Test
    fun `Google Play Games on PC is an emulator, but a phone called kiwi is not`() {
        val playGames =
            EmulatorDetector.BuildInfo(
                "kiwi", "google/kiwi_x/kiwi:14/x/1:user/release-keys", "kiwi_x", "HPE device",
                "Google", "google", "kiwi",
            )

        fun check(build: EmulatorDetector.BuildInfo) = EmulatorDetector(FakeProbe(), build).check()
        assertEquals(detected("playGames:kiwi_x"), check(playGames))
        assertEquals(clean, check(playGames.copy(model = "KIW-L24")))
        assertEquals(clean, check(playGames.copy(product = "kiwi")))
        val system =
            mapOf("ro.product.model" to "HPE device", "ro.product.name" to "kiwi_x")
        assertEquals(
            detected("playGames:kiwi_x"),
            EmulatorDetector(FakeProbe(properties = system), playGames.copy(model = "Phone 1"))
                .check(),
        )
    }

    @Test
    fun `emulator is found when its names were changed in Java only`() {
        val fake =
            EmulatorDetector.BuildInfo(
                "changed", "maker/phone:16/x/1:user/release-keys", "changed", "Phone 1",
                "Maker",
            )
        val real =
            mapOf(
                "ro.hardware" to "ranchu",
                "ro.build.fingerprint" to "google/sdk_gphone64/emu64a:16/x/1:user/release-keys",
                "ro.product.name" to "sdk_gphone64_arm64",
                "ro.product.model" to "Android SDK built for arm64",
                "ro.product.manufacturer" to "Genymotion",
            )
        val names =
            detected(
                "hardware:ranchu", "product:sdk_gphone64_arm64",
                "model:Android SDK built for arm64", "manufacturer",
            )
        assertEquals(names, EmulatorDetector(FakeProbe(properties = real), fake).check())
        // The same name in both places is reported once.
        assertEquals(
            names,
            EmulatorDetector(FakeProbe(properties = real), fake.copy(hardware = "ranchu")).check(),
        )
        val phone =
            mapOf(
                "ro.hardware" to "qcom",
                "ro.build.fingerprint" to "samsung/a/a:16/x/1:user/release-keys",
                "ro.product.name" to "a",
                "ro.product.model" to "SM-S911B",
                "ro.product.manufacturer" to "samsung",
            )
        assertEquals(clean, EmulatorDetector(FakeProbe(properties = phone), fake).check())
    }

    @Test
    fun `emulator is found by its apps and its graphics driver`() {
        val phone =
            EmulatorDetector.BuildInfo(
                "qcom", "maker/phone:16/x/1:user/release-keys", "phone", "Phone 1", "Maker",
                "maker", "phone",
            )

        fun check(
            apps: List<String> = emptyList(),
            renderer: () -> String = { "" },
        ) = EmulatorDetector(FakeProbe(), phone, { apps }, renderer).check()
        assertEquals(
            detected("app:com.bluestacks.settings"),
            check(listOf("com.android.settings", "com.bluestacks.settings")),
        )
        assertEquals(
            detected("renderer:android emulator"),
            check { "Android Emulator OpenGL ES Translator (ANGLE (Google, SwiftShader))" },
        )
        assertEquals(detected("renderer:swiftshader"), check { "Google SwiftShader" })
        for (real in listOf(
            "Adreno (TM) 740", "Mali-G715", "ANGLE (Samsung Xclipse 940) on Vulkan 1.3.279",
            "PowerVR Rogue GE8320", "NVIDIA Tegra", "Mesa Intel(R) UHD Graphics (TGL GT2)", "virgl",
        )) {
            assertEquals(clean, check { real }, real)
        }
        // The other signs still count if the driver fails.
        assertEquals(
            detected("app:com.bignox.app"),
            check(listOf("com.bignox.app")) { error("no driver") },
        )
        assertEquals(unknown("error:IllegalStateException"), check { error("no driver") })
        val noApps = { error("no apps") }
        assertEquals(
            detected("hardware:ranchu"),
            EmulatorDetector(FakeProbe(), phone.copy(hardware = "ranchu"), noApps).check(),
        )
        assertEquals(
            unknown("error:IllegalStateException"),
            EmulatorDetector(FakeProbe(), phone, noApps).check(),
        )
    }

    @Test
    fun `app integrity compares the package and every certificate`() {
        fun check(
            config: Map<String, Any>,
            hashes: Set<String> = setOf("good"),
            fileHashes: Set<String?> = setOf("good"),
        ) = AppIntegrityDetector("com.app", { fileHashes }, { hashes }).check(config)
        val expected =
            mapOf("androidPackageName" to "com.app", "androidCertificateHashes" to listOf("good"))
        assertEquals(clean, check(expected))
        assertEquals(detected("certificate:bad"), check(expected, setOf("bad")))
        assertEquals(detected("certificate:bad"), check(expected, setOf("good", "bad")))
        assertEquals(detected("apk:bad"), check(expected, fileHashes = setOf("bad")))
        for (unreadable in listOf(emptySet(), setOf(null), setOf("good", null))) {
            assertEquals(unknown("noApkCertificate"), check(expected, fileHashes = unreadable))
        }
        assertEquals(detected("apk:bad"), check(expected, fileHashes = setOf("bad", null)))
        // Without a hash to compare with, the file does not matter.
        assertEquals(
            clean,
            check(mapOf("androidPackageName" to "com.app"), fileHashes = setOf(null)),
        )
        assertEquals(UNKNOWN, check(expected, emptySet()).state)
        assertEquals(detected("package:com.app"), check(expected + ("androidPackageName" to "com.b")))
        assertEquals(UNKNOWN, check(emptyMap()).state)
    }

    @Test
    fun `store is official only when it is trusted`() {
        fun check(
            installer: String?,
            vararg stores: String,
        ) = UnofficialStoreDetector { installer }.check(mapOf("androidStores" to stores.toList()))
        assertEquals(clean, check("com.android.vending"))
        assertEquals(clean, check("com.huawei.appmarket", "com.huawei.appmarket"))
        assertEquals(detected("installer:com.huawei.appmarket"), check("com.huawei.appmarket"))
        assertEquals(detected("installer:none"), check(null))
    }

    @Test
    fun `the installer is not believed when a computer named it`() {
        fun installer(
            installing: String?,
            initiating: String?,
        ): String? {
            val source = mock(InstallSourceInfo::class.java)
            `when`(source.installingPackageName).thenReturn(installing)
            `when`(source.initiatingPackageName).thenReturn(initiating)
            val packages = mock(PackageManager::class.java)
            `when`(packages.getInstallSourceInfo("app")).thenReturn(source)
            return UnofficialStoreDetector.installerOf(packages, "app")
        }
        val play = "com.android.vending"
        val adb = "com.android.shell"
        assertEquals(play, installer(play, play))
        // "adb install -i com.android.vending"
        assertEquals(adb, installer(play, adb))
        assertEquals(null, installer(null, adb))
        // Android 11 does not know who started an installation from before the update to it.
        assertEquals(play, installer(play, null))
        // The maker of a phone can start an installation for a store.
        assertEquals(play, installer(play, "com.maker.setup"))
    }

    @Test
    fun `without the native library nothing found is not a good answer`() {
        val java = FakeProbe(isDirect = false)
        val missing = unknown("noNativeCode")
        val phone =
            EmulatorDetector.BuildInfo("qcom", "maker/phone:16", "phone", "Phone 1", "Maker")
        val config = mapOf("androidCertificateHashes" to listOf("good"))

        fun integrity(
            fileHash: String?,
            config: Map<String, Any>,
        ) = AppIntegrityDetector("a", { setOf(fileHash) }, { setOf("good") }, java.isDirect)
            .check(config)
        assertEquals(missing, root(java))
        assertEquals(missing, DebuggerDetector(java, false) { false }.check())
        assertEquals(missing, EmulatorDetector(java, phone).check())
        assertEquals(missing, integrity("good", config))

        // What was found still counts.
        assertEquals(
            detected("file:/sbin/su"),
            root(FakeProbe(files = setOf("/sbin/su"), isDirect = false)),
        )
        assertEquals(detected("java"), DebuggerDetector(java, false) { true }.check())
        assertEquals(
            detected("hardware:ranchu"),
            EmulatorDetector(java, phone.copy(hardware = "ranchu")).check(),
        )
        assertEquals(detected("apk:bad"), integrity("bad", config))
        // Nothing was read for the name of the package.
        assertEquals(clean, integrity(null, mapOf("androidPackageName" to "a")))
    }

    @Test
    fun `a library that cannot be loaded is noticed`() {
        // There is none for the computer that runs this test.
        assertEquals(false, NativeProbe.create().isDirect)
    }

    @Test
    fun `secure hardware is missing only when keys are in software`() {
        assertEquals(clean, SecureHardwareDetector { true }.check())
        assertEquals(detected("software"), SecureHardwareDetector { false }.check())
        assertEquals(UNKNOWN, SecureHardwareDetector { null }.check().state)
    }

    @Test
    fun `device binding notices another device until it is reset`() {
        var saved: String? = null
        val editor = mock(SharedPreferences.Editor::class.java)
        `when`(editor.putString(anyString(), any())).thenAnswer {
            saved = it.getArgument(1)
            editor
        }
        val preferences = mock(SharedPreferences::class.java)
        `when`(preferences.edit()).thenReturn(editor)
        `when`(preferences.getString(anyString(), any())).thenAnswer { saved }
        var deviceId: String? = "first"
        val detector = DeviceBindingDetector(preferences) { deviceId }

        assertEquals(clean, detector.check())
        assertEquals(clean, detector.check())
        deviceId = "second"
        assertEquals(detected("deviceChanged"), detector.check())
        assertEquals(detected("deviceChanged"), detector.check())
        detector.reset()
        assertEquals(clean, detector.check())
        detector.reset()
        deviceId = "third"
        assertEquals(detected("deviceChanged"), detector.check())
        deviceId = null
        assertEquals(UNKNOWN, detector.check().state)
    }

    @Test
    fun `time is spoofed when it is more than five minutes off`() {
        fun check(
            network: Long?,
            device: Long,
        ) = TimeSpoofingDetector({ network }, { device }).check()
        assertEquals(clean, check(1_000_000, 1_300_000))
        assertEquals(detected("offsetSeconds:301"), check(1_000_000, 1_301_000))
        assertEquals(detected("offsetSeconds:-301"), check(1_301_000, 1_000_000))
        assertEquals(UNKNOWN, check(null, 0).state)
    }

    @Test
    fun `adb off is not trusted on Android 17`() {
        fun check(
            on: String?,
            sdk: Int,
        ) = AdbDetector({ if (it == on) 1 else 0 }, sdk).check()
        assertEquals(clean, check(null, 36))
        assertEquals(UNKNOWN, check(null, 37).state)
        assertEquals(detected("usb"), check("adb_enabled", 37))
        assertEquals(detected("wifi"), check("adb_wifi_enabled", 30))
    }

    @Test
    fun `obfuscation is missing when the class kept its name`() {
        assertEquals(detected("android"), ObfuscationDetector().check())
        assertEquals(clean, ObfuscationDetector("a.b.c").check())
    }

    @Test
    fun `multi instance ignores other users of the device`() {
        fun check(
            dir: String,
            packages: List<String> = listOf("com.app"),
        ) = MultiInstanceDetector("com.app", dir) { packages }.check()
        for (dir in listOf(
            "/data/user/0/com.app", "/data/data/com.app", "/data/user/10/com.app",
            "/mnt/expand/57f8f4bc-abf4/user/0/com.app",
        )) {
            assertEquals(clean, check(dir), dir)
        }
        val clone = "/data/user/0/com.lbe.parallel/parallel/0/com.app"
        assertEquals(detected("folder:$clone"), check(clone))
        assertEquals(detected("clonedUser"), check("/data/user/999/com.app"))
        assertEquals(detected("uid:com.host"), check("/data/data/com.app", listOf("com.host")))
    }

    private fun wifi(
        type: Int?,
        isWifi: Boolean = true,
        sdk: Int = 34,
    ): DetectionResult {
        val network = mock(Network::class.java)
        val info = type?.let { mock(WifiInfo::class.java) }
        if (info != null) `when`(info.currentSecurityType).thenReturn(type)
        val capabilities = mock(NetworkCapabilities::class.java)
        `when`(capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)).thenReturn(isWifi)
        `when`(capabilities.transportInfo).thenReturn(info)
        val manager = mock(ConnectivityManager::class.java)
        `when`(manager.activeNetwork).thenReturn(network)
        `when`(manager.getNetworkCapabilities(network)).thenReturn(capabilities)
        return WifiDetector(manager, sdk).check()
    }

    @Test
    fun `wifi is unsecure when open or WEP`() {
        assertEquals(detected("open"), wifi(WifiInfo.SECURITY_TYPE_OPEN))
        assertEquals(detected("wep"), wifi(WifiInfo.SECURITY_TYPE_WEP))
        assertEquals(clean, wifi(WifiInfo.SECURITY_TYPE_SAE))
        assertEquals(clean, wifi(null, isWifi = false))
        assertEquals(UNKNOWN, wifi(WifiInfo.SECURITY_TYPE_UNKNOWN).state)
        assertEquals(UNKNOWN, wifi(null).state)
        assertEquals(UNKNOWN, wifi(WifiInfo.SECURITY_TYPE_OPEN, sdk = 30).state)
    }

    @Test
    fun `wifi is unknown when Android does not describe the network`() {
        val manager = mock(ConnectivityManager::class.java)
        assertEquals(clean, WifiDetector(manager, 34).check())
        val network = mock(Network::class.java)
        `when`(manager.activeNetwork).thenReturn(network)
        assertEquals(unknown("noNetworkDetails"), WifiDetector(manager, 34).check())
    }

    @Test
    @Suppress("DEPRECATION")
    fun `location is spoofed when an app supplied it`() {
        fun check(
            mocked: Boolean?,
            permission: Boolean = true,
        ): DetectionResult {
            val location = mocked?.let { mock(Location::class.java) }
            if (location != null) {
                `when`(location.isFromMockProvider).thenReturn(mocked)
                `when`(location.provider).thenReturn("gps")
            }
            val manager = mock(LocationManager::class.java)
            `when`(manager.allProviders).thenReturn(listOf("gps"))
            `when`(manager.getLastKnownLocation(eq("gps"))).thenReturn(location)
            return LocationSpoofingDetector(manager) { permission }.check()
        }
        assertEquals(clean, check(false))
        assertEquals(detected("provider:gps"), check(true))
        assertEquals(UNKNOWN, check(null).state)
        assertEquals(UNKNOWN, check(true, permission = false).state)
    }

    @Test
    fun `automation is found by app, monkey and harness`() {
        fun check(
            app: String? = null,
            monkey: Boolean = false,
            harness: Boolean = false,
        ) = AutomationDetector({ it == app }, { monkey }, { harness }).check()
        assertEquals(clean, check())
        assertEquals(detected("app:io.appium.settings"), check("io.appium.settings"))
        assertEquals(detected("monkey", "testHarness"), check(monkey = true, harness = true))
    }

    @Test
    fun `a failing or missing check is unknown`() {
        val broken =
            object : ThreatDetector {
                override val id = "broken"

                override fun check(): DetectionResult = throw IllegalStateException()
            }
        val missingLibrary =
            object : ThreatDetector {
                override val id = "missingLibrary"

                override fun check(): DetectionResult = throw UnsatisfiedLinkError()
            }
        val checks = ThreatChecks(listOf(broken, missingLibrary))
        assertEquals(UNKNOWN, checks.check("broken", emptyMap<String, Any>()).state)
        assertEquals(
            unknown("error:UnsatisfiedLinkError"),
            checks.check("missingLibrary", emptyMap<String, Any>()),
        )
        assertEquals(UNKNOWN, checks.check("jailbreak", emptyMap<String, Any>()).state)
    }

    @Test
    fun `an app with Friday in its name is not Frida`() {
        val folder = "/data/data/com.friday.app"
        fun maps(path: String) =
            FakeProbe(contents = mapOf("/proc/self/maps" to listOf("7f0-7f1 r-xp 0 fe:00 1 $path")))
        assertEquals(clean, HookDetector(maps("$folder/databases/a.db-shm")).check())
        assertEquals(clean, HookDetector(FakeProbe(openFiles = listOf("$folder/a.db"))).check())
        assertEquals(
            detected("library:frida"),
            HookDetector(maps("$folder/libfrida-gadget.so")).check(),
        )
    }

    @Test
    fun `the name of the app itself is not a hook`() {
        for (name in listOf("com.elfrida.app", "com.Exposed.app", "io.frida")) {
            fun check(
                path: String,
                open: String = "",
            ) = HookDetector(
                FakeProbe(
                    contents = mapOf("/proc/self/maps" to listOf("7f0-7f1 r-xp 0 fe:00 1 $path")),
                    openFiles = listOf(open),
                ),
                name,
            ).check()
            for (folder in listOf("/data/data/$name", "/data/user/0/$name", "/data/user_de/0/$name")) {
                assertEquals(clean, check("$folder/a.db-shm", "$folder/a.db"), folder)
                assertEquals(detected("library:frida"), check("$folder/libfrida-gadget.so"))
                assertEquals(detected("pipe"), check("/a", "$folder/linjector-1"))
            }
            // Only the folder with exactly this name.
            assertEquals(detected("library:frida"), check("/data/data/x.frida/a.so"))
        }
    }

    @Test
    fun `a library whose name only starts like a hooking one is honest`() {
        fun check(file: String) =
            HookDetector(
                FakeProbe(
                    contents =
                        mapOf("/proc/self/maps" to listOf("7f0-7f1 r-xp 0 fe:00 1 /data/app/a/$file")),
                ),
            ).check()
        assertEquals(clean, check("libpineapple.so"))
        assertEquals(detected("library:libpine"), check("libpine.so"))
    }
}
