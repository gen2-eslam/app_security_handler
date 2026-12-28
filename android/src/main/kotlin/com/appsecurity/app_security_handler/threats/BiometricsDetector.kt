package com.appsecurity.app_security_handler.threats

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector
import java.io.File
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator

/** A key that Android destroys when the enrolled biometrics change. */
internal interface BiometricKey {
    enum class State { VALID, INVALIDATED, MISSING }

    fun state(): State

    /** Returns false if the device has no strong biometrics enrolled. */
    fun create(): Boolean

    fun delete()
}

/**
 * Reports that a fingerprint or face was added since the first check, or that all
 * of them were removed.
 *
 * Android does not list the enrolled biometrics, but it can tie a key to them.
 * [marker] remembers that the key was made, because Android can delete the key when
 * the screen lock is removed. The user is never asked to authenticate.
 */
internal class BiometricsDetector(
    private val key: BiometricKey,
    private val marker: File,
) : ThreatDetector {
    override val id = "biometricsChanged"

    @Synchronized
    override fun check(): DetectionResult =
        when (key.state()) {
            BiometricKey.State.VALID -> resultOf(emptyList())
            BiometricKey.State.INVALIDATED -> resultOf(listOf("changed"))
            BiometricKey.State.MISSING ->
                if (marker.exists()) resultOf(listOf("removed")) else remember()
        }

    /** Accepts the current biometrics, if this check was ever used. */
    @Synchronized
    fun reset() {
        if (!marker.exists()) return
        key.delete()
        marker.delete()
        remember()
    }

    private fun remember(): DetectionResult {
        if (!key.create()) return unknown("noBiometrics")
        marker.createNewFile()
        return resultOf(emptyList())
    }
}

internal class SystemBiometricKey : BiometricKey {
    override fun state(): BiometricKey.State {
        val key =
            try {
                KeyStore.getInstance(STORE).apply { load(null) }.getKey(ALIAS, null)
            } catch (error: UnrecoverableKeyException) {
                if (isInvalidated(error)) return BiometricKey.State.INVALIDATED
                throw error
            } ?: return BiometricKey.State.MISSING
        return try {
            // Only prepares the key. Using it would need the user's finger.
            Cipher.getInstance(TRANSFORMATION).init(Cipher.ENCRYPT_MODE, key)
            BiometricKey.State.VALID
        } catch (_: KeyPermanentlyInvalidatedException) {
            BiometricKey.State.INVALIDATED
        }
    }

    override fun create(): Boolean =
        try {
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE).apply {
                init(
                    KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_CBC)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_PKCS7)
                        .setUserAuthenticationRequired(true)
                        .setInvalidatedByBiometricEnrollment(true)
                        .build(),
                )
            }.generateKey()
            true
        } catch (_: GeneralSecurityException) {
            false
        } catch (_: IllegalStateException) {
            // At least one biometric must be enrolled to make such a key.
            false
        }

    override fun delete() = KeyStore.getInstance(STORE).apply { load(null) }.deleteEntry(ALIAS)

    companion object {
        private const val STORE = "AndroidKeyStore"
        private const val ALIAS = "app_security_handler_biometrics"
        private const val TRANSFORMATION = "AES/CBC/PKCS7Padding"

        /**
         * Android can say that the key was destroyed when it is read, and not only when it
         * is used. It throws the same exception when the key store fails, which says nothing
         * about the biometrics. Only the message and the missing cause tell them apart.
         */
        fun isInvalidated(error: UnrecoverableKeyException): Boolean =
            error.cause == null && error.message in INVALIDATED_MESSAGES

        private val INVALIDATED_MESSAGES =
            setOf("User changed or deleted their auth credentials", "Key permanently invalidated")
    }
}
