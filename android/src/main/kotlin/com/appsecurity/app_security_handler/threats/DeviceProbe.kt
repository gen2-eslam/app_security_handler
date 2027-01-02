package com.appsecurity.app_security_handler.threats

import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/** The result of comparing the code in memory with its files. */
internal data class CodeCheck(
    /** The libraries whose code differs. */
    val modified: List<String>,
    /** The important ones, such as libc.so, that could not be compared. */
    val unchecked: List<String> = emptyList(),
)

/** What the checks read from the system. Tests replace it. */
internal open class DeviceProbe {
    /**
     * Whether it reads without the functions of Java. This one does not, so a tool that hides
     * something can answer for it.
     */
    open val isDirect: Boolean = false

    /** Why finding nothing is not a good answer with this probe, or null if it is. */
    val limitation: String?
        get() = if (isDirect) null else NO_NATIVE_CODE

    open fun exists(path: String): Boolean = File(path).exists()

    /** The lines of a file such as /proc/self/maps, or null if it cannot be read. */
    open fun lines(path: String): List<String>? =
        try {
            File(path).readLines()
        } catch (_: IOException) {
            null
        }

    open fun fileSize(path: String): Long? = File(path).length().takeIf { it > 0 }

    /** Exactly this part of a file, or null. */
    open fun readAt(
        path: String,
        offset: Long,
        size: Int,
    ): ByteArray? =
        try {
            RandomAccessFile(path, "r").use { file ->
                file.seek(offset)
                ByteArray(size).also(file::readFully)
            }
        } catch (_: IOException) {
            null
        }

    open fun threadIds(): List<String> = File("/proc/self/task").list().orEmpty().toList()

    open fun threadNames(): List<String> =
        threadIds().mapNotNull { lines("/proc/self/task/$it/comm")?.firstOrNull() }

    /** What the open files of this process point to. */
    open fun openFiles(): List<String> = emptyList()

    /** Null if no code can be compared with its file. */
    open fun checkCode(): CodeCheck? = null

    /** Whether a library was loaded from memory, and not from a file. */
    open fun hasLibraryInMemory(): Boolean = false

    /** Functions that now lead to code that is in no library, or in one of a root tool. */
    open fun changedFunctions(): List<String> = emptyList()

    /**
     * Memory that is not as Android leaves it, such as `writableCode:libc.so`, or null if that
     * cannot be checked.
     */
    open fun memoryChanges(): List<String>? = null

    /** Java methods that give another answer than the system itself. */
    open fun differentAnswers(): List<String> = emptyList()

    open fun property(name: String): String =
        try {
            val process = ProcessBuilder("getprop", name).redirectErrorStream(true).start()
            process.inputStream.bufferedReader().use { it.readText() }.trim()
        } catch (_: IOException) {
            ""
        }

    open fun isLocalPortOpen(port: Int): Boolean =
        try {
            Socket().use {
                val localhost = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
                it.connect(InetSocketAddress(localhost, port), 200)
            }
            true
        } catch (_: IOException) {
            false
        } catch (_: SecurityException) {
            // The app has no INTERNET permission.
            false
        }

    open fun hasClass(name: String): Boolean =
        try {
            Class.forName(name, false, javaClass.classLoader)
            true
        } catch (_: ClassNotFoundException) {
            false
        } catch (_: LinkageError) {
            false
        }

    companion object {
        const val NO_NATIVE_CODE = "noNativeCode"
    }
}
