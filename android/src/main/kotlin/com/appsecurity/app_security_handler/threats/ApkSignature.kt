package com.appsecurity.app_security_handler.threats

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Reads the signing certificates from an APK file.
 *
 * A hook in this process can change what Android's PackageManager answers, but
 * not what is in the file. Android checked the signature when it installed the
 * app, so this only has to find the part that Android used. See
 * https://source.android.com/docs/security/features/apksigning/v3
 */
internal class ApkSignature(
    private val probe: DeviceProbe,
    private val sdkInt: Int,
) {
    /**
     * The certificates, or none if the file cannot be read or only has the oldest
     * kind of signature.
     */
    fun certificates(path: String): List<ByteArray> =
        try {
            val blocks = signingBlock(path)?.let(::entries).orEmpty()
            sequenceOf(
                blocks[V32].takeIf { sdkInt >= 37 }?.let(::hybridSigners),
                blocks[V31].takeIf { sdkInt >= 33 }?.let { signers(it, hasVersions = true) },
                blocks[V3].takeIf { sdkInt >= 28 }?.let { signers(it, hasVersions = true) },
                blocks[V2]?.let { signers(it, hasVersions = false) },
            ).firstOrNull { !it.isNullOrEmpty() }.orEmpty()
        } catch (_: RuntimeException) {
            // The file is not what it should be.
            emptyList()
        }

    /** The block is right before the list of files at the end of the APK. */
    private fun signingBlock(path: String): ByteBuffer? {
        val size = probe.fileSize(path) ?: return null
        val tailSize = minOf(size, MAX_TAIL).toInt()
        val tail = read(path, size - tailSize, tailSize) ?: return null
        val end =
            (tailSize - END_SIZE downTo 0).firstOrNull {
                tail.getInt(it) == END_MAGIC &&
                    tail.getShort(it + 20).toInt() and 0xffff == tailSize - END_SIZE - it
            } ?: return null
        val filesStart = tail.getInt(end + 16).toLong() and 0xffffffffL
        val footer = read(path, filesStart - FOOTER_SIZE, FOOTER_SIZE) ?: return null
        val blockSize = footer.getLong(0)
        val magic = ByteArray(16).also { footer.position(8); footer.get(it) }
        if (!magic.contentEquals(BLOCK_MAGIC) || blockSize !in FOOTER_SIZE..MAX_BLOCK) return null
        return read(path, filesStart - blockSize, (blockSize - FOOTER_SIZE).toInt())
    }

    private fun read(
        path: String,
        offset: Long,
        size: Int,
    ): ByteBuffer? = probe.readAt(path, offset, size)?.let(::littleEndian)

    private fun entries(block: ByteBuffer): Map<Int, ByteBuffer> =
        buildMap {
            while (block.hasRemaining()) {
                val size = block.getLong()
                val entry = take(block, size.toInt())
                val id = entry.getInt()
                // Android uses the first one.
                if (id !in this) put(id, entry.slice().order(ByteOrder.LITTLE_ENDIAN))
            }
        }

    private fun signers(
        block: ByteBuffer,
        hasVersions: Boolean,
    ): List<ByteArray> =
        buildList {
            val signers = next(block)
            while (signers.hasRemaining()) {
                val signer = next(signers)
                val signedData = next(signer)
                if (hasVersions && sdkInt !in signer.getInt()..signer.getInt()) continue
                next(signedData) // The hashes of the content.
                val certificate = next(next(signedData))
                add(ByteArray(certificate.remaining()).also(certificate::get))
            }
        }

    /**
     * Android 17 can want two signatures, of which one is safe from quantum computers.
     * That one is the app's identity, and the only one that Android itself reports.
     */
    private fun hybridSigners(block: ByteBuffer): List<ByteArray> {
        val signers = signers(block, hasVersions = true)
        return signers.filter(::isQuantumSafe).ifEmpty { signers }
    }

    private fun isQuantumSafe(certificate: ByteArray): Boolean {
        val content = String(certificate, Charsets.ISO_8859_1)
        return ML_DSA.any { it in content }
    }

    /** The next part, which starts with its size. */
    private fun next(buffer: ByteBuffer): ByteBuffer = take(buffer, buffer.getInt())

    private fun take(
        buffer: ByteBuffer,
        size: Int,
    ): ByteBuffer {
        require(size in 0..buffer.remaining())
        val part = buffer.slice().order(ByteOrder.LITTLE_ENDIAN)
        part.limit(size)
        buffer.position(buffer.position() + size)
        return part
    }

    private fun littleEndian(bytes: ByteArray) =
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

    private companion object {
        const val V2 = 0x7109871a
        const val V3 = 0xf05368c0.toInt()
        const val V31 = 0x1b93ad61
        const val V32 = 0x70e1c89f

        /** The names of ML-DSA-65 and ML-DSA-87 in a certificate: 2.16.840.1.101.3.4.3.18 and 19. */
        val ML_DSA =
            listOf(18, 19).map {
                val name = listOf(0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, it)
                String(name.map(Int::toByte).toByteArray(), Charsets.ISO_8859_1)
            }
        const val END_MAGIC = 0x06054b50
        const val END_SIZE = 22
        const val MAX_TAIL = 65535L + END_SIZE
        const val FOOTER_SIZE = 24
        const val MAX_BLOCK = 8L * 1024 * 1024
        val BLOCK_MAGIC = "APK Sig Block 42".toByteArray()
    }
}
