package com.appsecurity.app_security_handler.detectors

/** One kind of threat check. Add a new check by adding a new implementation. */
internal interface ThreatDetector {
    /** The name Dart uses to ask for this check. */
    val id: String

    fun check(): DetectionResult
}

/** A check that can also report changes as they happen. */
internal interface ObservableThreatDetector : ThreatDetector {
    /** Reports the current result, then every change, on the main thread. */
    fun start(onResult: (DetectionResult) -> Unit)

    fun stop()
}

internal enum class DetectionState(val wireName: String) {
    ACTIVE("active"),
    INACTIVE("inactive"),

    /** The check could not run. Never report this as [INACTIVE]. */
    UNKNOWN("unknown"),
}

internal data class DetectionResult(
    val state: DetectionState,
    val details: List<String> = emptyList(),
) {
    fun toMap(): Map<String, Any> = mapOf("state" to state.wireName, "details" to details)
}
