package com.appsecurity.app_security_handler.threats

import android.annotation.TargetApi
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate

/** Creates a short-lived key to learn how the device keeps its keys. */
internal class KeyStoreProbe {
    /** Null if Android does not say. */
    fun isHardwareBacked(): Boolean? =
        withKey(challenge = null) { key, _ ->
            val info =
                KeyFactory.getInstance(key.algorithm, STORE).getKeySpec(key, KeyInfo::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                isHardwareLevel(info.securityLevel)
            } else {
                @Suppress("DEPRECATION")
                info.isInsideSecureHardware
            }
        }

    /** The certificates that describe a key made for [challenge], the key's own first. */
    fun attest(challenge: ByteArray): List<X509Certificate> =
        withKey(challenge) { _, chain -> chain }

    @TargetApi(Build.VERSION_CODES.S)
    private fun isHardwareLevel(level: Int): Boolean? =
        when (level) {
            KeyProperties.SECURITY_LEVEL_SOFTWARE -> false
            KeyProperties.SECURITY_LEVEL_UNKNOWN -> null
            else -> true
        }

    // One at a time: two checks can run together and share the alias.
    private fun <T> withKey(
        challenge: ByteArray?,
        use: (PrivateKey, List<X509Certificate>) -> T,
    ): T =
        synchronized(LOCK) {
            val store = KeyStore.getInstance(STORE).apply { load(null) }
            try {
                KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE).apply {
                    initialize(
                        KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                            .setDigests(KeyProperties.DIGEST_SHA256)
                            .setAttestationChallenge(challenge)
                            .build(),
                    )
                }.generateKeyPair()
                use(
                    store.getKey(ALIAS, null) as PrivateKey,
                    store.getCertificateChain(ALIAS).orEmpty().map { it as X509Certificate },
                )
            } finally {
                store.deleteEntry(ALIAS)
            }
        }

    private companion object {
        const val STORE = "AndroidKeyStore"
        const val ALIAS = "app_security_handler_probe"
        val LOCK = Any()
    }
}
