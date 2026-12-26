package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector

/**
 * Finds an app that runs inside a cloning app, such as Parallel Space.
 *
 * A cloning app keeps the data in its own folder and runs the app with its own
 * user id. Work profiles and other users of the device are normal, so they are
 * not reported.
 */
internal class MultiInstanceDetector(
    private val packageName: String,
    private val dataDir: String,
    private val packagesOfUid: () -> List<String>,
) : ThreatDetector {
    override val id = "multiInstance"

    override fun check(): DetectionResult =
        resultOf(
            buildList {
                val match = DATA_DIR.matchEntire(dataDir)
                if (match == null || match.groupValues[2] != packageName) add("folder:$dataDir")
                // The user that Xiaomi and others create for cloned apps.
                if (match?.groupValues?.get(1) == "999") add("clonedUser")
                val packages = packagesOfUid()
                if (packages.isNotEmpty() && packageName !in packages) add("uid:${packages.first()}")
            },
        )

    private companion object {
        val DATA_DIR =
            Regex("(?:/mnt/expand/[^/]+|/data)/(?:data|user(?:_de)?/(\\d+))/([^/]+)/?")
    }
}
