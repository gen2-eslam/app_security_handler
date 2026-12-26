package com.appsecurity.app_security_handler.threats

import android.os.Build
import android.os.SystemClock
import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector
import java.time.DateTimeException
import kotlin.math.abs

/** Compares the device's clock with the time Android got from the network. */
internal class TimeSpoofingDetector(
    private val networkTime: () -> Long?,
    private val deviceTime: () -> Long = System::currentTimeMillis,
) : ThreatDetector {
    override val id = "timeSpoofing"

    override fun check(): DetectionResult {
        val expected = networkTime() ?: return unknown("noNetworkTime")
        val seconds = (deviceTime() - expected) / 1000
        return resultOf(
            if (abs(seconds) > ALLOWED_SECONDS) listOf("offsetSeconds:$seconds") else emptyList(),
        )
    }

    companion object {
        /** The Dart side uses the same limit. */
        const val ALLOWED_SECONDS = 300L

        /** Needs Android 13, and a device that has synchronized its time. */
        fun androidNetworkTime(): Long? =
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                null
            } else {
                try {
                    SystemClock.currentNetworkTimeClock().millis()
                } catch (_: DateTimeException) {
                    null
                }
            }
    }
}
