package com.appsecurity.app_security_handler.integrity

import android.content.Context
import android.os.Build
import android.util.Base64
import com.google.android.gms.tasks.Task
import com.google.android.gms.tasks.Tasks
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityException
import com.google.android.play.core.integrity.StandardIntegrityManager.PrepareIntegrityTokenRequest
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenRequest
import com.google.android.play.core.integrity.model.StandardIntegrityErrorCode
import java.security.MessageDigest

/** Makes a token for a hash. */
internal typealias TokenSource = (String) -> Task<String>

/** Gets Play Integrity tokens, which only the app's server can read. */
internal class PlayIntegrity(
    private val prepare: (Long) -> Task<TokenSource>,
    private val sdkInt: Int = Build.VERSION.SDK_INT,
    private val encode: (ByteArray) -> String = { Base64.encodeToString(it, Base64.NO_WRAP) },
) {
    /** Slow to get, so it is kept. Only used on the main thread. */
    private var ready: Pair<Long, TokenSource>? = null

    /** Calls back on the main thread, with what Dart expects or with an error. */
    fun request(
        cloudProjectNumber: Long,
        challenge: String,
        onProof: (Map<String, Any>) -> Unit,
        onError: (Exception) -> Unit,
    ) {
        val hash = encode(MessageDigest.getInstance("SHA-256").digest(challenge.toByteArray()))
        val answer = { token: String ->
            onProof(
                mapOf(
                    "type" to "playIntegrity",
                    "token" to token,
                    // Before Android 13, Google does not need proof from the hardware.
                    "provesBootloader" to (sdkInt >= Build.VERSION_CODES.TIRAMISU),
                ),
            )
        }
        val prepareAndAsk = {
            prepare(cloudProjectNumber)
                .addOnSuccessListener { source ->
                    ready = cloudProjectNumber to source
                    source(hash).addOnSuccessListener(answer).addOnFailureListener(onError)
                }.addOnFailureListener(onError)
        }
        val source = ready?.takeIf { it.first == cloudProjectNumber }?.second
        if (source == null) {
            prepareAndAsk()
            return
        }
        source(hash).addOnSuccessListener(answer).addOnFailureListener { error ->
            if (isExpired(error)) {
                ready = null
                prepareAndAsk()
            } else {
                onError(error)
            }
        }
    }

    companion object {
        fun create(context: Context): PlayIntegrity {
            val manager by lazy { IntegrityManagerFactory.createStandard(context) }
            return PlayIntegrity(
                prepare = { project ->
                    manager
                        .prepareIntegrityToken(
                            PrepareIntegrityTokenRequest.builder()
                                .setCloudProjectNumber(project)
                                .build(),
                        ).onSuccessTask { provider ->
                            val source: TokenSource = { hash ->
                                provider
                                    .request(
                                        StandardIntegrityTokenRequest.builder()
                                            .setRequestHash(hash)
                                            .build(),
                                    ).onSuccessTask { Tasks.forResult(it.token()) }
                            }
                            Tasks.forResult(source)
                        }
                },
            )
        }

        /** What tells a mistake in the setup from a problem that passes. Null for other errors. */
        fun detailsOf(error: Exception): Map<String, Any>? =
            (error as? StandardIntegrityException)?.let {
                mapOf("errorCode" to it.errorCode, "isRemediable" to it.isRemediable)
            }

        private fun isExpired(error: Exception) =
            (error as? StandardIntegrityException)?.errorCode ==
                StandardIntegrityErrorCode.INTEGRITY_TOKEN_PROVIDER_INVALID
    }
}
