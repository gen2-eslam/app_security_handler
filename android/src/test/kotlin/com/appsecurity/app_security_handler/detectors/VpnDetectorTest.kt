package com.appsecurity.app_security_handler.detectors

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import kotlin.test.Test
import kotlin.test.assertEquals

internal class VpnDetectorTest {
    private val connectivityManager = mock(ConnectivityManager::class.java)
    private val network = mock(Network::class.java)
    private val detector = VpnDetector(connectivityManager)

    private fun useNetwork(isVpn: Boolean) {
        val capabilities = mock(NetworkCapabilities::class.java)
        `when`(capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)).thenReturn(isVpn)
        val link = mock(LinkProperties::class.java)
        `when`(link.interfaceName).thenReturn(if (isVpn) "tun0" else "wlan0")
        `when`(connectivityManager.activeNetwork).thenReturn(network)
        `when`(connectivityManager.getNetworkCapabilities(network)).thenReturn(capabilities)
        `when`(connectivityManager.getLinkProperties(network)).thenReturn(link)
    }

    @Test
    fun `active with the interface name when the default network is a VPN`() {
        useNetwork(isVpn = true)
        assertEquals(DetectionResult(DetectionState.ACTIVE, listOf("tun0")), detector.check())
    }

    @Test
    fun `inactive when the default network is not a VPN`() {
        useNetwork(isVpn = false)
        assertEquals(DetectionResult(DetectionState.INACTIVE), detector.check())
    }

    @Test
    fun `inactive when offline`() {
        assertEquals(DetectionResult(DetectionState.INACTIVE), detector.check())
    }

    @Test
    fun `unknown when the network has no capabilities`() {
        `when`(connectivityManager.activeNetwork).thenReturn(network)
        assertEquals(DetectionResult(DetectionState.UNKNOWN), detector.check())
    }

    @Test
    fun `unknown when Android refuses the query`() {
        `when`(connectivityManager.activeNetwork).thenThrow(SecurityException())
        assertEquals(DetectionResult(DetectionState.UNKNOWN), detector.check())
    }
}
