package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector
import java.math.BigInteger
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
    private val isAnyRevoked: (List<BigInteger>) -> Boolean?,
    private val packageName: String,
    private val trustedRoots: Set<String> = GOOGLE_ROOTS,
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
        return evaluate(KeyAttestation.parse(extension), challenge, packageName, isFromGoogle(chain)) {
            isAnyRevoked(chain.map { it.serialNumber })
        }
    }

    private fun isFromGoogle(chain: List<X509Certificate>): Boolean =
        try {
            chain.zipWithNext { certificate, issuer -> certificate.verify(issuer.publicKey) }
            val root = chain.last().publicKey.encoded
            val hash =
                MessageDigest.getInstance("SHA-256").digest(root)
                    .joinToString("") { "%02x".format(it) }
            // An app can sign a false certificate with a key that has a real
            // one. Then the real one is also in the chain, but not first.
            hash in trustedRoots &&
                chain.drop(1).all { it.getExtensionValue(KeyAttestation.OID) == null }
        } catch (_: GeneralSecurityException) {
            false
        }

    companion object {
        /** SHA-256 of the public keys in https://android.googleapis.com/attestation/root. */
        private val GOOGLE_ROOTS =
            setOf(
                "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae",
                "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec",
                "448683040b314116a2de8d318812da1d14ee2102a661859d8a8750ab1e4234c1",
            )

        /** Such as a real statement that another app or device was asked for. */
        private fun isForAnotherApp(
            packages: List<String>,
            packageName: String,
        ) = packages.isNotEmpty() && packageName !in packages && UNKNOWN_PACKAGE !in packages

        /** What Android writes when it could not find the name. */
        private const val UNKNOWN_PACKAGE = "UnknownPackage"

        fun evaluate(
            attestation: KeyAttestation,
            challenge: ByteArray,
            packageName: String,
            isFromGoogle: Boolean,
            isRevoked: () -> Boolean?,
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
                isForAnotherApp(attestation.packages, packageName) -> unknown("wrongApp")
                !isFromGoogle -> unknown("untrustedRoot")
                // Asked last, because it can need a download.
                else ->
                    when (isRevoked()) {
                        true -> resultOf(listOf("revokedKey"))
                        false -> resultOf(emptyList())
                        null -> unknown("noRevocationList")
                    }
            }
        }
    }
}
