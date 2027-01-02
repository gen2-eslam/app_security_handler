package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.DetectionState
import com.appsecurity.app_security_handler.threats.KeyAttestation.RootOfTrust
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import java.math.BigInteger
import java.security.MessageDigest
import java.security.PublicKey
import java.security.cert.CertificateException
import java.security.cert.CertificateExpiredException
import java.security.cert.X509Certificate
import javax.security.auth.x500.X500Principal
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
        bootKey: ByteArray = ByteArray(32),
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
                    octets(bootKey),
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
        assertEquals(RootOfTrust(false, 2, "00".repeat(32)), parsed.rootOfTrust)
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
        isInDate: Boolean = true,
        trustedKeys: Set<String> = emptySet(),
        isRevoked: () -> Boolean? = { false },
    ) = BootloaderDetector.evaluate(
        KeyAttestation.parse(extension), asked, "com.app", isFromGoogle, isInDate, trustedKeys,
        isRevoked,
    )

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
        evaluate(extension(), isInDate = false, isRevoked = fail)
    }

    @Test
    fun `accepts the key of another system only if all else is proven`() {
        val key = "ab".repeat(32)
        val system = ByteArray(32) { 0xab.toByte() }
        val good = extension(state = 1, bootKey = system)
        val keys = setOf(key)
        assertEquals(DetectionState.INACTIVE, evaluate(good, trustedKeys = keys).state)
        assertEquals(listOf("selfSignedSystem"), evaluate(good).details)
        assertEquals(
            listOf("selfSignedSystem"),
            evaluate(extension(state = 1), trustedKeys = keys).details,
        )
        assertEquals(
            listOf("unlocked", "selfSignedSystem"),
            evaluate(
                extension(locked = false, state = 1, bootKey = system), trustedKeys = keys,
            ).details,
        )
        assertEquals(
            listOf("unverifiedSystem"),
            evaluate(extension(state = 2, bootKey = system), trustedKeys = keys).details,
        )
        assertEquals(
            unknown("untrustedRoot"), evaluate(good, isFromGoogle = false, trustedKeys = keys),
        )
        assertEquals(
            unknown("wrongChallenge"), evaluate(good, asked = ByteArray(32), trustedKeys = keys),
        )
        assertEquals(
            listOf("revokedKey"), evaluate(good, trustedKeys = keys, isRevoked = { true }).details,
        )
    }

    @Test
    fun `reads the accepted keys from the configuration`() {
        val config = mapOf("trustedAndroidBootKeys" to listOf("AB".repeat(32)))
        val system = ByteArray(32) { 0xab.toByte() }
        // The proof is not from Google, which is only looked at when the key is accepted.
        val detector =
            BootloaderDetector(
                { listOf(certificate(1, extension(state = 1, bootKey = system, challenge = it))) },
                { false }, "com.app",
            )
        assertEquals(unknown("untrustedRoot"), detector.check(config))
        assertEquals(listOf("selfSignedSystem"), detector.check().details)
    }

    private fun certificate(
        serial: Long,
        extension: ByteArray? = null,
        dateError: CertificateException? = null,
        subject: String? = null,
    ): X509Certificate {
        val key = mock(PublicKey::class.java)
        `when`(key.encoded).thenReturn(byteArrayOf(serial.toByte()))
        return mock(X509Certificate::class.java).also {
            `when`(it.publicKey).thenReturn(key)
            `when`(it.serialNumber).thenReturn(BigInteger.valueOf(serial))
            `when`(it.getExtensionValue(KeyAttestation.OID)).thenReturn(extension)
            if (dateError != null) `when`(it.checkValidity()).thenThrow(dateError)
            if (subject != null) `when`(it.subjectX500Principal).thenReturn(X500Principal(subject))
        }
    }

    private fun check(
        revoked: Long? = null,
        middle: ByteArray? = null,
        expired: Int? = null,
        subject: String? = null,
    ): DetectionResult {
        fun error(place: Int) = if (place == expired) CertificateExpiredException() else null
        val root =
            MessageDigest.getInstance("SHA-256").digest(byteArrayOf(3))
                .joinToString("") { "%02x".format(it) }
        return BootloaderDetector(
            attest = {
                listOf(
                    certificate(1, extension(challenge = it), error(1)),
                    certificate(2, middle, error(2), subject),
                    certificate(3, dateError = error(3)),
                )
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
    fun `an expired certificate counts only from the factory`() {
        val remote = "CN=Droid CA2, O=Google LLC"
        assertEquals(unknown("expiredCertificate"), check(expired = 2, subject = remote))
        assertEquals(unknown("expiredCertificate"), check(expired = 2))
        for (factory in listOf("OID.2.5.4.5=f9200, OID.2.5.4.12=TEE", "OID.2.5.4.12=TEE, OID.2.5.4.5=f9")) {
            assertEquals(DetectionState.INACTIVE, check(expired = 2, subject = factory).state)
        }
        // The device chose the dates of its own key, and the root is known.
        for (place in listOf(1, 3)) {
            assertEquals(DetectionState.INACTIVE, check(expired = place, subject = remote).state)
        }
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
