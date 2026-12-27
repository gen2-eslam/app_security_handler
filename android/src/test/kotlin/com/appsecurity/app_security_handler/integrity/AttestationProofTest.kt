package com.appsecurity.app_security_handler.integrity

import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

internal class AttestationProofTest {
    private val encode = Base64.getEncoder()::encodeToString

    private fun certificate(vararg bytes: Byte): X509Certificate =
        mock(X509Certificate::class.java).also { `when`(it.encoded).thenReturn(bytes) }

    @Test
    fun `sends the chain in order, made for the hash of the challenge`() {
        var asked = ByteArray(0)
        val chain = listOf(certificate(1), certificate(2))
        val proof =
            AttestationProof.of("abc", {
                asked = it
                chain
            }, encode)
        assertEquals(mapOf<String, Any>("keyAttestation" to listOf("AQ==", "Ag==")), proof)
        assertContentEquals(MessageDigest.getInstance("SHA-256").digest("abc".toByteArray()), asked)
    }

    @Test
    fun `is empty when the device cannot do it`() {
        assertEquals(emptyMap(), AttestationProof.of("abc", { emptyList() }, encode))
        assertEquals(
            emptyMap(),
            AttestationProof.of("abc", { throw GeneralSecurityException() }, encode),
        )
        assertEquals(
            emptyMap(),
            AttestationProof.of("abc", { throw IllegalStateException() }, encode),
        )
    }
}
