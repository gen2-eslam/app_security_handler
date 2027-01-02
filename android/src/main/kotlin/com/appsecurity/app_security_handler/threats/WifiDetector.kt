package com.appsecurity.app_security_handler.threats

import android.annotation.TargetApi
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.os.Build
import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector

/** Reports a Wi-Fi network without a password or with broken encryption. */
internal class WifiDetector(
    private val connectivityManager: ConnectivityManager,
    private val sdkInt: Int = Build.VERSION.SDK_INT,
) : ThreatDetector {
    override val id = "unsecureWifi"

    override fun check(): DetectionResult {
        val network = connectivityManager.activeNetwork ?: return resultOf(emptyList())
        val capabilities =
            connectivityManager.getNetworkCapabilities(network) ?: return unknown("noNetworkDetails")
        if (!capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
            return resultOf(emptyList())
        }
        if (sdkInt < Build.VERSION_CODES.S) return unknown("notSupported")
        return evaluate(capabilities)
    }

    @TargetApi(Build.VERSION_CODES.S)
    private fun evaluate(capabilities: NetworkCapabilities): DetectionResult =
        // Over a VPN, Android describes the VPN instead of the Wi-Fi.
        when ((capabilities.transportInfo as? WifiInfo)?.currentSecurityType) {
            null, WifiInfo.SECURITY_TYPE_UNKNOWN -> unknown("noNetworkDetails")
            WifiInfo.SECURITY_TYPE_OPEN -> resultOf(listOf("open"))
            WifiInfo.SECURITY_TYPE_WEP -> resultOf(listOf("wep"))
            else -> resultOf(emptyList())
        }
}
