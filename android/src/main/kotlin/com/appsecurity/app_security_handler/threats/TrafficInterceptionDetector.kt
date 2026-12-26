package com.appsecurity.app_security_handler.threats

import android.net.ConnectivityManager
import android.net.ProxyInfo
import android.net.Uri
import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector
import java.security.KeyStore
import java.security.cert.X509Certificate

/**
 * Finds what someone needs to read the traffic of the device: a proxy, or a
 * certificate authority that is not part of Android.
 *
 * Companies and schools use both too.
 */
internal class TrafficInterceptionDetector(
    private val readProxy: () -> String?,
    private val readUserAuthorities: () -> List<String>,
) : ThreatDetector {
    override val id = "trafficInterception"

    override fun check(): DetectionResult =
        resultOf(
            listOfNotNull(readProxy()?.let { "proxy:$it" }) +
                readUserAuthorities().distinct().sorted().map { "certificate:$it" },
        )

    companion object {
        fun proxyOf(manager: ConnectivityManager): String? = manager.defaultProxy?.let(::describe)

        fun describe(proxy: ProxyInfo): String? =
            when {
                // Android then runs a proxy of its own, so its host says nothing.
                proxy.pacFileUrl != null && proxy.pacFileUrl != Uri.EMPTY -> "automatic"
                proxy.host.isNullOrEmpty() -> null
                else -> "${proxy.host}:${proxy.port}"
            }

        /** The names of the authorities that the user or a company added. */
        fun userAuthorities(): List<String> {
            val store = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
            return store.aliases().toList()
                // The others start with "system:".
                .filter { it.startsWith("user:") }
                .map { alias ->
                    (store.getCertificate(alias) as? X509Certificate)?.subjectX500Principal?.name
                        ?: alias
                }
        }
    }
}
