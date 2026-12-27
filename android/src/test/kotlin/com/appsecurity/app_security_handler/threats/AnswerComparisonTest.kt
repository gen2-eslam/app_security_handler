package com.appsecurity.app_security_handler.threats

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

internal class AnswerComparisonTest {
    private val files = setOf("/system/bin/sh", "/sbin/su")
    private val properties = mapOf("ro.build.tags" to "test-keys")

    private fun compare(
        javaExists: (String) -> Boolean = files::contains,
        javaProperty: (String) -> String = { properties[it].orEmpty() },
        nativeExists: (String) -> Boolean = files::contains,
    ) = AnswerComparison(
        nativeExists = nativeExists,
        nativeProperty = { properties[it].orEmpty() },
        javaExists = javaExists,
        javaProperty = javaProperty,
    ).differences()

    @Test
    fun `the same answers are fine, also on a rooted device`() {
        assertEquals(emptyList(), compare())
    }

    @Test
    fun `a method that hides one root file is found`() {
        assertEquals(
            listOf("answer:File.exists"),
            compare(javaExists = { it != "/sbin/su" && it in files }),
        )
    }

    @Test
    fun `a method that always gives the same answer is found`() {
        assertEquals(listOf("answer:File.exists"), compare(javaExists = { false }))
        assertEquals(listOf("answer:File.exists"), compare(javaExists = { true }))
    }

    @Test
    fun `a method that changes a property is found`() {
        assertEquals(
            listOf("answer:SystemProperties.get"),
            compare(javaProperty = { "release-keys" }),
        )
    }

    @Test
    fun `a file that appears between the questions is not a lie`() {
        val asked = mutableSetOf<String>()
        // Not there the first time, and there after that.
        val appears = { path: String -> path in files && !asked.add(path) }
        assertEquals(emptyList(), compare(nativeExists = appears))
    }

    @Test
    fun `a method that fails is no proof`() {
        assertEquals(
            emptyList(),
            compare(
                javaExists = { throw SecurityException() },
                javaProperty = { throw NoSuchMethodException() },
            ),
        )
    }

    @Test
    fun `every root file is compared`() {
        assertTrue(AnswerComparison.PATHS.containsAll(RootDetector.PATHS))
    }
}
