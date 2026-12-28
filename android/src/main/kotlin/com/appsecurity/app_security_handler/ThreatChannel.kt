package com.appsecurity.app_security_handler

import android.content.Context
import android.os.Handler
import android.os.Looper
import com.appsecurity.app_security_handler.integrity.AttestationProof
import com.appsecurity.app_security_handler.malware.MalwareScanner
import com.appsecurity.app_security_handler.threats.KeyStoreProbe
import com.appsecurity.app_security_handler.threats.ThreatChecks
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.security.cert.X509Certificate
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/** Answers the calls that are too slow for the main thread. */
internal class ThreatChannel(
    private val threats: ThreatChecks,
    private val scanner: MalwareScanner,
    private val attest: (ByteArray) -> List<X509Certificate> = KeyStoreProbe()::attest,
) {
    private val executor: ExecutorService = Executors.newFixedThreadPool(4)
    private val mainHandler = Handler(Looper.getMainLooper())

    constructor(context: Context) : this(ThreatChecks.create(context), MalwareScanner(context))

    /** Returns false if the call is not for this class. */
    fun handle(
        call: MethodCall,
        result: MethodChannel.Result,
    ): Boolean {
        val arguments = call.arguments as? Map<*, *> ?: emptyMap<String, Any>()
        val work: () -> Any? =
            when (call.method) {
                "checkThreat" -> {
                    {
                        val config = arguments["config"] as? Map<*, *> ?: emptyMap<String, Any>()
                        threats.check(arguments["id"] as? String, config).toMap()
                    }
                }
                "trustCurrentDevice" -> {
                    {
                        threats.trustCurrentDevice()
                        null
                    }
                }
                "scanForMalware" -> {
                    { scanner.scan(arguments) }
                }
                "appIcon" -> {
                    { scanner.icon(call.arguments as String) }
                }
                else -> return false
            }
        run(result, work)
        return true
    }

    /** Answers with [proof], and with the statement of the secure hardware if there is one. */
    fun addKeyAttestation(
        proof: Map<String, Any>,
        challenge: String,
        result: MethodChannel.Result,
    ) {
        // The proof can come after Flutter stopped, and then nobody waits for it.
        if (!executor.isShutdown) run(result) { proof + AttestationProof.of(challenge, attest) }
    }

    private fun run(
        result: MethodChannel.Result,
        work: () -> Any?,
    ) = executor.execute {
        try {
            val answer = work()
            mainHandler.post { result.success(answer) }
        } catch (error: Throwable) {
            // Also an Error, which would close the app here.
            mainHandler.post { result.error("security_check_failed", error.message, null) }
        }
    }

    fun close() = executor.shutdown()
}
