package com.appsecurity.app_security_handler.threats

/**
 * Asks Java and the system the same questions, to find Java methods that lie.
 *
 * Frida can replace a method without a change to its record, which the check for
 * changed methods does not see. This check does not care how a method was replaced,
 * but it finds nothing while the method still gives the right answers.
 */
internal class AnswerComparison(
    private val nativeExists: (String) -> Boolean,
    private val nativeProperty: (String) -> String,
    private val javaExists: (String) -> Boolean,
    private val javaProperty: (String) -> String,
) {
    fun differences(): List<String> =
        buildList {
            if (PATHS.any { differs(it, nativeExists, javaExists) }) add("answer:File.exists")
            if (PROPERTIES.any { differs(it, nativeProperty, javaProperty) }) {
                add("answer:SystemProperties.get")
            }
        }

    /** Asks twice, because a file can appear between the two questions. */
    private fun <T> differs(
        name: String,
        native: (String) -> T,
        java: (String) -> T,
    ): Boolean =
        try {
            (1..2).all { native(name) != java(name) }
        } catch (_: Exception) {
            // Java could not answer, for example because the method is not there.
            false
        }

    companion object {
        /** One file that every device has, and those that tools hide. */
        val PATHS = listOf("/system/bin/sh") + RootDetector.PATHS

        /** These cannot change while the device is on. */
        val PROPERTIES =
            listOf(
                "ro.build.tags", "ro.build.type", "ro.build.fingerprint", "ro.debuggable",
                "ro.secure", "ro.adb.secure", "ro.hardware", "ro.product.model",
            )
    }
}
