package com.appsecurity.app_security_handler.threats

import android.os.Build
import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector

/** Finds out whether USB or wireless debugging is on. */
internal class AdbDetector(
    private val readSetting: (String) -> Int,
    private val sdkInt: Int = Build.VERSION.SDK_INT,
) : ThreatDetector {
    override val id = "adb"

    override fun check(): DetectionResult {
        val findings =
            buildList {
                if (readSetting("adb_enabled") != 0) add("usb")
                // Not documented by Android.
                if (readSetting("adb_wifi_enabled") != 0) add("wifi")
            }
        // Android 17 can answer 0 to every app, so there it does not mean off.
        return if (findings.isEmpty() && sdkInt >= 37) unknown() else resultOf(findings)
    }
}
