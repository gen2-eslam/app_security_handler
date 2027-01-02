package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.ThreatChannel
import com.appsecurity.app_security_handler.detectors.DetectionResult
import java.io.File
import java.lang.reflect.Method
import java.lang.reflect.Modifier

/**
 * Reads the system without the functions of Java and libc, which hooking tools
 * replace to hide themselves. See native_probe.cpp.
 */
internal class NativeProbe private constructor() : DeviceProbe() {
    override val isDirect = true

    override fun exists(path: String): Boolean = nativeExists(path)

    override fun lines(path: String): List<String>? = nativeRead(path)?.toLines()

    override fun fileSize(path: String): Long? = nativeFileSize(path).takeIf { it > 0 }

    override fun readAt(
        path: String,
        offset: Long,
        size: Int,
    ): ByteArray? = nativeReadAt(path, offset, size)

    override fun threadIds(): List<String> =
        nativeFolder("/proc/self/task")?.toLines().orEmpty()

    override fun openFiles(): List<String> = nativeFolder("/proc/self/fd")?.toLines().orEmpty()

    override fun property(name: String): String = nativeProperty(name)?.decodeToString().orEmpty()

    private val recentCode =
        Recent {
            nativeModifiedCode()?.toLines()?.partition { !it.startsWith("?") }
                ?.let { (modified, unchecked) -> CodeCheck(modified, unchecked.map { it.drop(1) }) }
        }

    private val recentFunctions = Recent(scan = ::findChangedFunctions)

    override fun checkCode(): CodeCheck? = recentCode.get()

    override fun hasLibraryInMemory(): Boolean = nativeHasLibraryInMemory()

    override fun changedFunctions(): List<String> = recentFunctions.get()

    override fun memoryChanges(): List<String>? {
        val changes = nativeMemoryChanges()?.toLines() ?: return null
        val own = ownMethods().filter { Modifier.isNative(it.modifiers) }.toTypedArray()
        val isReplaced = nativeHasOtherTargets(own, Math::class.java.declaredMethods)
        return if (isReplaced) changes + "method:app_security_handler" else changes
    }

    private fun findChangedFunctions(): List<String> {
        val own = ownMethods()
        val methods = own + watchedMethods()
        val samples = Math::class.java.declaredMethods
        return nativeChangedTables()?.toLines().orEmpty().map { "table:$it" } +
            nativeChangedMethods(methods.toTypedArray(), samples).map { index ->
                // R8 changes the names of the package's own methods.
                if (index < own.size) {
                    "method:app_security_handler"
                } else {
                    methods[index].let { "method:${it.declaringClass.simpleName}.${it.name}" }
                }
            }.distinct() // Methods with the same name.
    }

    override fun differentAnswers(): List<String> =
        AnswerComparison(
            nativeExists = ::exists,
            nativeProperty = ::property,
            javaExists = { File(it).exists() },
            javaProperty = ::javaProperty,
        ).differences()

    /** Android's own method, which apps can only call by its name. */
    private fun javaProperty(name: String): String =
        Class.forName("android.os.SystemProperties")
            .getDeclaredMethod("get", String::class.java)
            .invoke(null, name) as String

    private fun ByteArray.toLines() = decodeToString().lines().dropLastWhile(String::isEmpty)

    private external fun nativeExists(path: String): Boolean

    private external fun nativeRead(path: String): ByteArray?

    private external fun nativeFileSize(path: String): Long

    private external fun nativeReadAt(
        path: String,
        offset: Long,
        size: Int,
    ): ByteArray?

    /** The entries of a folder. A link is replaced by its target. */
    private external fun nativeFolder(path: String): ByteArray?

    /** Null if there is no such property, or if apps may not read it. */
    private external fun nativeProperty(name: String): ByteArray?

    /** With a question mark before what could not be compared. */
    private external fun nativeModifiedCode(): ByteArray?

    private external fun nativeHasLibraryInMemory(): Boolean

    private external fun nativeChangedTables(): ByteArray?

    private external fun nativeMemoryChanges(): ByteArray?

    private external fun nativeHasOtherTargets(
        methods: Array<Method>,
        samples: Array<Method>,
    ): Boolean

    private external fun nativeChangedMethods(
        methods: Array<Method>,
        samples: Array<Method>,
    ): IntArray

    companion object {
        /** Methods that hooking tools often replace, to hide or to get past a check. */
        private fun watchedMethods(): List<Method> =
            listOf(
                "android.app.ApplicationPackageManager" to "getPackageInfo",
                "android.app.ApplicationPackageManager" to "getInstallerPackageName",
                "android.app.ApplicationPackageManager" to "getInstallSourceInfo",
                "android.app.KeyguardManager" to "isDeviceSecure",
                "android.hardware.biometrics.BiometricPrompt" to "authenticate",
                "android.location.Location" to "isFromMockProvider",
                "android.location.Location" to "isMock",
                "android.net.NetworkCapabilities" to "hasTransport",
                "android.os.Debug" to "isDebuggerConnected",
                "android.os.SystemProperties" to "get",
                "android.provider.Settings\$Global" to "getInt",
                "android.provider.Settings\$Global" to "getString",
                "android.provider.Settings\$Secure" to "getString",
                "android.security.keystore.KeyInfo" to "getSecurityLevel",
                "android.security.keystore.KeyInfo" to "isInsideSecureHardware",
                "android.view.Window" to "setFlags",
                "java.io.File" to "exists",
                "java.lang.ProcessBuilder" to "start",
                "java.lang.Runtime" to "exec",
                "java.security.KeyStore" to "getCertificateChain",
                "java.security.MessageDigest" to "digest",
                "java.security.Signature" to "sign",
                "javax.crypto.Cipher" to "doFinal",
                "javax.net.ssl.SSLContext" to "init",
            ).groupBy({ it.first }, { it.second }).flatMap { (name, methods) ->
                try {
                    Class.forName(name).declaredMethods.filter {
                        it.name in methods && !Modifier.isAbstract(it.modifiers)
                    }
                } catch (_: ReflectiveOperationException) {
                    emptyList()
                } catch (_: LinkageError) {
                    // A type that this Android version does not have.
                    emptyList()
                }
            }

        /**
         * The methods of this package that every result goes through. Replacing one of them would
         * hide all the others.
         */
        fun ownMethods(): List<Method> =
            listOf(
                NativeProbe::class, ThreatChecks::class, ThreatChannel::class,
                DetectionResult::class, Sources::class, HookDetector::class, MemoryDetector::class,
                Recent::class, RootDetector::class,
                DebuggerDetector::class, EmulatorDetector::class, AppIntegrityDetector::class,
            ).flatMap { type ->
                try {
                    type.java.declaredMethods.filter { !Modifier.isAbstract(it.modifiers) }
                } catch (_: LinkageError) {
                    emptyList()
                }
            }

        /** Without the library, the checks read the system through Java and say so. */
        fun create(): DeviceProbe =
            try {
                System.loadLibrary("app_security_handler")
                NativeProbe()
            } catch (_: LinkageError) {
                DeviceProbe()
            }
    }
}
