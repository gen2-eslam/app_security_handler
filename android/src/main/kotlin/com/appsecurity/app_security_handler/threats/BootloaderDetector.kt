package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate

/**
 * Asks the secure hardware whether the bootloader is locked and Android was
 * verified at start.
 *
 * System properties are not used, because root can change them.
 */
internal class BootloaderDetector(
    private val attest: (ByteArray) -> List<X509Certificate>,
) : ThreatDetector {
    override val id = "bootloader"

    override fun check(): DetectionResult {
        val challenge = ByteArray(32).also(SecureRandom()::nextBytes)
        val chain =
            try {
                attest(challenge)
            } catch (_: GeneralSecurityException) {
                return unknown("notSupported")
            }
        val extension =
            chain.firstOrNull()?.getExtensionValue(KeyAttestation.OID)
                ?: return unknown("notSupported")
        return evaluate(KeyAttestation.parse(extension), challenge, isFromGoogle(chain))
    }

    companion object {
        /** SHA-256 of the public keys in https://android.googleapis.com/attestation/root. */
        private val GOOGLE_ROOTS =
            setOf(
                "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae",
                "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec",
                "448683040b314116a2de8d318812da1d14ee2102a661859d8a8750ab1e4234c1",
            )

        fun evaluate(
            attestation: KeyAttestation,
            challenge: ByteArray,
            isFromGoogle: Boolean,
        ): DetectionResult {
            if (!attestation.isFromHardware) return unknown("softwareAttestation")
            val root = attestation.rootOfTrust ?: return unknown("notSupported")
            val findings =
                buildList {
                    if (!root.isLocked) add("unlocked")
                    when (root.bootState) {
                        0 -> Unit
                        1 -> add("selfSignedSystem")
                        2 -> add("unverifiedSystem")
                        else -> add("verificationFailed")
                    }
                }
            // A bad answer is believed from anyone. A good one needs proof.
            return when {
                findings.isNotEmpty() -> resultOf(findings)
                !attestation.challenge.contentEquals(challenge) -> unknown("wrongChallenge")
                !isFromGoogle -> unknown("untrustedRoot")
                else -> resultOf(emptyList())
            }
        }

        private fun isFromGoogle(chain: List<X509Certificate>): Boolean =
            try {
                chain.zipWithNext { certificate, issuer -> certificate.verify(issuer.publicKey) }
                val root = chain.last().publicKey.encoded
                MessageDigest.getInstance("SHA-256").digest(root)
                    .joinToString("") { "%02x".format(it) } in GOOGLE_ROOTS
            } catch (_: GeneralSecurityException) {
                false
            }
    }
}
