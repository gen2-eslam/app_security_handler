package com.appsecurity.app_security_handler.threats

import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals

internal class ApkSignatureTest {
    private val file = File.createTempFile("app", ".apk")

    @AfterTest
    fun deleteFile() {
        file.delete()
    }

    private fun int(value: Int) = numbers(4) { putInt(value) }

    private fun numbers(
        size: Int,
        write: ByteBuffer.() -> Unit,
    ) = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN).apply(write).array()

    private fun sized(vararg parts: ByteArray): ByteArray {
        val content = parts.fold(ByteArray(0), ByteArray::plus)
        return int(content.size) + content
    }

    private fun signer(
        certificate: String,
        versions: IntRange? = null,
    ): ByteArray {
        val range = versions?.let { int(it.first) + int(it.last) } ?: ByteArray(0)
        val bytes = certificate.toByteArray(Charsets.ISO_8859_1)
        val certificates = sized(sized(bytes), sized("older".toByteArray()))
        return sized(sized(sized("digest".toByteArray()), certificates, range), range, sized(), sized())
    }

    private fun entry(
        id: Int,
        vararg signers: ByteArray,
    ): ByteArray {
        val content = int(id) + sized(*signers)
        return numbers(8) { putLong(content.size.toLong()) } + content
    }

    private fun certificates(
        sdkInt: Int,
        vararg entries: ByteArray,
        comment: String = "",
        magic: String = "APK Sig Block 42",
    ): List<String> {
        val content = entries.fold(ByteArray(0), ByteArray::plus)
        val size = numbers(8) { putLong(content.size + 24L) }
        val files = "files".toByteArray()
        val apk = ByteArrayOutputStream()
        apk.write(files)
        if (entries.isNotEmpty()) apk.write(size + content + size + magic.toByteArray())
        val directory = apk.size()
        apk.write(files)
        apk.write(
            numbers(22) {
                putInt(0, 0x06054b50)
                putInt(16, directory)
                putShort(20, comment.length.toShort())
            },
        )
        apk.write(comment.toByteArray())
        file.writeBytes(apk.toByteArray())
        return ApkSignature(DeviceProbe(), sdkInt).certificates(file.path)
            .map { String(it, Charsets.ISO_8859_1) }
    }

    private val v2 = entry(0x7109871a, signer("v2"))
    private val v3 = entry(0xf05368c0.toInt(), signer("v3", 28..32), signer("v3 new", 33..99))
    private val v31 = entry(0x1b93ad61, signer("v3.1", 34..99))
    private val padding = entry(0x42726577, ByteArray(100))

    @Test
    fun `reads the certificate that this Android version uses`() {
        assertEquals(listOf("v2"), certificates(27, padding, v2, v3, v31))
        assertEquals(listOf("v3"), certificates(30, padding, v2, v3, v31))
        assertEquals(listOf("v3 new"), certificates(33, v2, v3, v31))
        assertEquals(listOf("v3.1"), certificates(34, v2, v3, v31, comment = "a comment"))
        assertEquals(listOf("v2"), certificates(34, v2))
    }

    @Test
    fun `reads the quantum-safe signer that Android 17 uses`() {
        for (last in listOf('\u0012', '\u0013')) {
            val safe = "new \u0006\u0009\u0060\u0086\u0048\u0001\u0065\u0003\u0004\u0003$last key"
            val both = listOf(signer("classic", 37..99), signer(safe, 37..99))
            for (signers in listOf(both, both.reversed())) {
                val v32 = entry(0x70e1c89f, *signers.toTypedArray())
                assertEquals(listOf(safe), certificates(37, v2, v3, v31, v32))
                // Older versions do not know it.
                assertEquals(listOf("v3.1"), certificates(36, v2, v3, v31, v32))
            }
        }
        val later = entry(0x70e1c89f, signer("a", 38..99), signer("b", 38..99))
        assertEquals(listOf("v3.1"), certificates(37, v2, v3, v31, later))
    }

    @Test
    fun `reads every signer and only the first block of a kind`() {
        val two = entry(0x7109871a, signer("a"), signer("b"))
        assertEquals(listOf("a", "b"), certificates(34, two, v2))
    }

    @Test
    fun `finds nothing in a file without a signing block`() {
        assertEquals(emptyList<String>(), certificates(34))
        assertEquals(emptyList<String>(), certificates(34, v2, magic = "APK Sig Block 41"))
        assertEquals(emptyList<String>(), certificates(34, v2.copyOf(v2.size - 3)))
        file.writeText("no APK")
        val signature = ApkSignature(DeviceProbe(), 34)
        assertEquals(0, signature.certificates(file.path).size)
        assertEquals(0, signature.certificates("/missing").size)
    }

    @Test
    fun `also reads the APK that the process has in memory`() {
        val real = "/data/app/~~x==/com.app-y==/base.apk"
        val maps =
            listOf(
                "7f0-7f1 r--p 0 fe:00 1 $real",
                "7f1-7f2 r--p 0 fe:00 2 /data/app/~~z==/com.google.webview-1==/base.apk",
                "7f2-7f3 r-xp 0 fe:00 3 /system/lib64/libc.so",
                "7f3-7f4 rw-p 0 00:00 0",
            )
        assertEquals(
            setOf(real, "/data/user/0/com.app/cache/origin.apk"),
            AppIntegrityDetector.apkPaths(maps, "/data/user/0/com.app/cache/origin.apk", "com.app"),
        )
    }
}
