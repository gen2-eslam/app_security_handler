package com.appsecurity.app_security_handler.integrity

import android.util.Base64
import java.security.MessageDigest
import java.security.cert.X509Certificate

/** The hardware's statement about the device, for the app's server to check. */
internal object AttestationProof {
    /**
     * Empty if the device gives no statement. The server decides what that means, and
     * the rest of the proof still counts.
     */
    fun of(
        challenge: String,
        attest: (ByteArray) -> List<X509Certificate>,
        encode: (ByteArray) -> String = { Base64.encodeToString(it, Base64.NO_WRAP) },
    ): Map<String, Any> =
        try {
            val hash = MessageDigest.getInstance("SHA-256").digest(challenge.toByteArray())
            val chain = attest(hash).map { encode(it.encoded) }
            if (chain.isEmpty()) emptyMap() else mapOf("keyAttestation" to chain)
        } catch (_: Exception) {
            // Keystore also throws its own runtime errors.
            emptyMap()
        }
}
