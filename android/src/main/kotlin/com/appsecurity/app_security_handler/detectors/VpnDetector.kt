package com.appsecurity.app_security_handler.detectors

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Handler
import android.os.Looper

/**
 * Finds a VPN by asking whether this app's default network runs over one.
 *
 * If the user excluded this app from the VPN, its traffic does not use the VPN
 * and the result is [DetectionState.INACTIVE].
 */
internal class VpnDetector(
    private val connectivityManager: ConnectivityManager,
) : ObservableThreatDetector {
    override val id = "vpn"

    private val mainHandler by lazy { Handler(Looper.getMainLooper()) }
    private var callback: DefaultNetworkCallback? = null

    override fun check(): DetectionResult =
        try {
            val network = connectivityManager.activeNetwork
            if (network == null) {
                DetectionResult(DetectionState.INACTIVE)
            } else {
                evaluate(
                    connectivityManager.getNetworkCapabilities(network),
                    connectivityManager.getLinkProperties(network),
                )
            }
        } catch (_: RuntimeException) {
            DetectionResult(DetectionState.UNKNOWN)
        }

    override fun start(onResult: (DetectionResult) -> Unit) {
        stop()
        val newCallback = DefaultNetworkCallback(onResult)
        callback = newCallback
        // Android sends no callback while the device is offline, so report first.
        newCallback.report(check())
        try {
            connectivityManager.registerDefaultNetworkCallback(newCallback)
        } catch (_: RuntimeException) {
            callback = null
            onResult(DetectionResult(DetectionState.UNKNOWN))
        }
    }

    override fun stop() {
        val oldCallback = callback ?: return
        callback = null
        connectivityManager.unregisterNetworkCallback(oldCallback)
    }

    private fun evaluate(
        capabilities: NetworkCapabilities?,
        link: LinkProperties?,
    ): DetectionResult =
        when {
            capabilities == null -> DetectionResult(DetectionState.UNKNOWN)
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ->
                DetectionResult(DetectionState.ACTIVE, listOfNotNull(link?.interfaceName))
            else -> DetectionResult(DetectionState.INACTIVE)
        }

    /**
     * Uses only the values Android passes in. Querying [connectivityManager]
     * from inside a callback can return data that is out of date.
     */
    private inner class DefaultNetworkCallback(
        private val onResult: (DetectionResult) -> Unit,
    ) : ConnectivityManager.NetworkCallback() {
        private var capabilities: NetworkCapabilities? = null
        private var link: LinkProperties? = null
        private var lastReported: DetectionResult? = null

        override fun onAvailable(network: Network) {
            capabilities = null
            link = null
        }

        override fun onCapabilitiesChanged(
            network: Network,
            networkCapabilities: NetworkCapabilities,
        ) {
            capabilities = networkCapabilities
            reportWhenComplete()
        }

        override fun onLinkPropertiesChanged(
            network: Network,
            linkProperties: LinkProperties,
        ) {
            link = linkProperties
            reportWhenComplete()
        }

        override fun onLost(network: Network) {
            report(DetectionResult(DetectionState.INACTIVE))
        }

        private fun reportWhenComplete() {
            if (capabilities != null && link != null) report(evaluate(capabilities, link))
        }

        fun report(result: DetectionResult) {
            mainHandler.post {
                if (callback === this && result != lastReported) {
                    lastReported = result
                    onResult(result)
                }
            }
        }
    }
}
