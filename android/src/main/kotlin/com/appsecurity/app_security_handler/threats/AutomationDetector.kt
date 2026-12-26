package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.ThreatDetector

/** Looks for tools that drive the app instead of a person, such as Appium. */
internal class AutomationDetector(
    private val isInstalled: (String) -> Boolean,
    private val isMonkey: () -> Boolean,
    private val isTestHarness: () -> Boolean,
) : ThreatDetector {
    override val id = "automation"

    override fun check(): DetectionResult =
        resultOf(
            buildList {
                AUTOMATION_APPS.filter(isInstalled).forEach { add("app:$it") }
                if (isMonkey()) add("monkey")
                if (isTestHarness()) add("testHarness")
            },
        )

    companion object {
        /** Also listed under queries in the manifest, or Android hides them. */
        val AUTOMATION_APPS =
            listOf(
                "io.appium.uiautomator2.server", "io.appium.uiautomator2.server.test",
                "io.appium.settings", "io.appium.unlock",
            )
    }
}
