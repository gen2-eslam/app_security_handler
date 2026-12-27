package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.DetectionState
import com.appsecurity.app_security_handler.threats.KeyAttestation.RootOfTrust
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import java.math.BigInteger
import java.security.MessageDigest
import java.security.PublicKey
import java.security.cert.X509Certificate
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

internal class KeyAttestationTest {
    private val challenge = ByteArray(32) { it.toByte() }

    private fun der(
        tag: List<Int>,
        vararg parts: ByteArray,
    ): ByteArray {
        val value = parts.fold(ByteArray(0), ByteArray::plus)
        val length =
            if (value.size < 128) listOf(value.size) else listOf(0x82, value.size shr 8, value.size and 0xff)
        return (tag + length).map(Int::toByte).toByteArray() + value
    }

    private fun integer(value: Int) = der(listOf(2), byteArrayOf(value.toByte()))

    private fun enumerated(value: Int) = der(listOf(10), byteArrayOf(value.toByte()))

    private fun octets(value: ByteArray) = der(listOf(4), value)

    private fun extension(
        level: Int = 1,
        locked: Boolean = true,
        state: Int = 0,
        challenge: ByteArray = this.challenge,
        packages: List<String>? = listOf("com.app"),
    ): ByteArray {
        val applicationId =
            packages?.let { names ->
                val infos =
                    names.map { der(listOf(0x30), octets(it.toByteArray()), integer(1)) }
                // 709 as a long-form context tag.
                der(
                    listOf(0xbf, 0x85, 0x45),
                    octets(
                        der(
                            listOf(0x30),
                            der(listOf(0x31), *infos.toTypedArray()),
                            der(listOf(0x31), octets(ByteArray(32))),
                        ),
                    ),
                )
            } ?: ByteArray(0)
        val rootOfTrust =
            der(
                // 704 as a long-form context tag.
                listOf(0xbf, 0x85, 0x40),
                der(
                    listOf(0x30),
                    octets(ByteArray(32)),
                    der(listOf(1), byteArrayOf(if (locked) -1 else 0)),
                    enumerated(state),
                    octets(ByteArray(32)),
                ),
            )
        return octets(
            der(
                listOf(0x30),
                integer(4), enumerated(level), integer(41), enumerated(level),
                octets(challenge), octets(ByteArray(0)),
                der(listOf(0x30), der(listOf(0xbf, 0x85, 0x3d), integer(1)), applicationId),
                der(listOf(0x30), der(listOf(0xa2), integer(3)), rootOfTrust),
            ),
        )
    }

    @Test
    fun `reads the root of trust`() {
        val parsed = KeyAttestation.parse(extension(locked = false, state = 2))
        assertEquals(true, parsed.isFromHardware)
        assertContentEquals(challenge, parsed.challenge)
        assertEquals(RootOfTrust(isLocked = false, bootState = 2), parsed.rootOfTrust)
    }

    @Test
    fun `refuses data that is cut off`() {
        val whole = extension()
        assertFailsWith<IllegalArgumentException> {
            KeyAttestation.parse(whole.copyOf(whole.size - 5))
        }
    }

    private fun evaluate(
        extension: ByteArray,
        isFromGoogle: Boolean = true,
        asked: ByteArray = challenge,
        isRevoked: () -> Boolean? = { false },
    ) = BootloaderDetector.evaluate(KeyAttestation.parse(extension), asked, "com.app", isFromGoogle, isRevoked)

    @Test
    fun `only a locked, verified and proven device is clean`() {
        assertEquals(DetectionState.INACTIVE, evaluate(extension()).state)
        assertEquals(DetectionState.UNKNOWN, evaluate(extension(level = 0)).state)
        assertEquals(DetectionState.UNKNOWN, evaluate(extension(), isFromGoogle = false).state)
        assertEquals(DetectionState.UNKNOWN, evaluate(extension(), asked = ByteArray(32)).state)
    }

    @Test
    fun `does not trust a statement that was made for another app`() {
        assertEquals(
            listOf("com.other", "com.app"),
            KeyAttestation.parse(extension(packages = listOf("com.other", "com.app"))).packages,
        )
        assertEquals(
            listOf("wrongApp"),
            evaluate(extension(packages = listOf("com.other"))).details,
        )
        // Apps can share a key store, and Android does not always know the name.
        for (packages in listOf(listOf("com.other", "com.app"), listOf("UnknownPackage"), null)) {
            assertEquals(DetectionState.INACTIVE, evaluate(extension(packages = packages)).state)
        }
        // A bad answer still counts.
        assertEquals(
            listOf("unlocked"),
            evaluate(extension(locked = false, packages = listOf("com.other"))).details,
        )
    }

    @Test
    fun `a clean answer needs a key that is not revoked`() {
        assertEquals(listOf("revokedKey"), evaluate(extension(), isRevoked = { true }).details)
        val unsure = evaluate(extension(), isRevoked = { null })
        assertEquals(DetectionState.UNKNOWN, unsure.state)
        assertEquals(listOf("noRevocationList"), unsure.details)
    }

    @Test
    fun `asks for the list only when all else is good`() {
        val fail = { error("asked") }
        evaluate(extension(locked = false), isRevoked = fail)
        evaluate(extension(level = 0), isRevoked = fail)
        evaluate(extension(), isFromGoogle = false, isRevoked = fail)
        evaluate(extension(), asked = ByteArray(32), isRevoked = fail)
    }

    private fun certificate(
        serial: Long,
        extension: ByteArray? = null,
    ): X509Certificate {
        val key = mock(PublicKey::class.java)
        `when`(key.encoded).thenReturn(byteArrayOf(serial.toByte()))
        return mock(X509Certificate::class.java).also {
            `when`(it.publicKey).thenReturn(key)
            `when`(it.serialNumber).thenReturn(BigInteger.valueOf(serial))
            `when`(it.getExtensionValue(KeyAttestation.OID)).thenReturn(extension)
        }
    }

    private fun check(
        revoked: Long? = null,
        middle: ByteArray? = null,
    ): DetectionResult {
        val root =
            MessageDigest.getInstance("SHA-256").digest(byteArrayOf(3))
                .joinToString("") { "%02x".format(it) }
        return BootloaderDetector(
            attest = {
                listOf(certificate(1, extension(challenge = it)), certificate(2, middle), certificate(3))
            },
            isAnyRevoked = { serials -> serials.any { it.toLong() == revoked } },
            packageName = "com.app",
            trustedRoots = setOf(root),
        ).check()
    }

    @Test
    fun `checks every certificate in the chain`() {
        assertEquals(DetectionState.INACTIVE, check().state)
        for (serial in 1L..3L) assertEquals(listOf("revokedKey"), check(revoked = serial).details)
    }

    @Test
    fun `does not trust a certificate signed by an attested key`() {
        assertEquals(listOf("untrustedRoot"), check(middle = extension(locked = false)).details)
    }

    @Test
    fun `names what is wrong with the start`() {
        assertEquals(
            listOf("unlocked", "unverifiedSystem"),
            evaluate(extension(locked = false, state = 2), isFromGoogle = false).details,
        )
        assertEquals(listOf("selfSignedSystem"), evaluate(extension(state = 1)).details)
        assertEquals(listOf("verificationFailed"), evaluate(extension(state = 3)).details)
    }
}
