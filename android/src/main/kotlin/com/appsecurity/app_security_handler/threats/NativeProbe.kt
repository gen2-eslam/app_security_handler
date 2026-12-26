package com.appsecurity.app_security_handler.threats

/**
 * Reads the system without the functions of Java and libc, which hooking tools
 * replace to hide themselves. See native_probe.cpp.
 */
internal class NativeProbe private constructor() : DeviceProbe() {
    override fun exists(path: String): Boolean = nativeExists(path)

    override fun lines(path: String): List<String>? = nativeRead(path)?.toLines()

    override fun threadNames(): List<String> =
        nativeFolder("/proc/self/task")?.toLines().orEmpty().mapNotNull {
            lines("/proc/self/task/$it/comm")?.firstOrNull()
        }

    override fun openFiles(): List<String> = nativeFolder("/proc/self/fd")?.toLines().orEmpty()

    override fun modifiedCode(): List<String>? = nativeModifiedCode()?.toLines()

    private fun ByteArray.toLines() = decodeToString().lines().dropLastWhile(String::isEmpty)

    private external fun nativeExists(path: String): Boolean

    private external fun nativeRead(path: String): ByteArray?

    /** The entries of a folder. A link is replaced by its target. */
    private external fun nativeFolder(path: String): ByteArray?

    private external fun nativeModifiedCode(): ByteArray?

    companion object {
        /** Without the library, the checks read the system through Java. */
        fun create(): DeviceProbe =
            try {
                System.loadLibrary("app_security_handler")
                NativeProbe()
            } catch (_: LinkageError) {
                DeviceProbe()
            }
    }
}
