package com.appsecurity.app_security_handler.threats

import java.io.File
import java.io.IOException
import java.math.BigInteger
import java.nio.file.Files
import java.util.concurrent.TimeUnit
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

internal class RevokedKeysTest {
    private val folder = Files.createTempDirectory("revoked").toFile()
    private val cache = File(folder, "keys.json")
    private var now = 1_800_000_000_000
    private var downloads = 0
    private var answer: () -> String = { LIST }
    private val keys =
        RevokedKeys(
            cache,
            {
                downloads++
                answer()
            },
            { now },
        )

    @AfterTest
    fun cleanUp() {
        folder.deleteRecursively()
    }

    private fun contains(vararg serials: String) =
        keys.containsAny(serials.map { BigInteger(it, 16) })

    private fun pass(days: Long) {
        now += TimeUnit.DAYS.toMillis(days)
    }

    @Test
    fun `finds revoked and suspended keys anywhere in the chain`() {
        assertEquals(true, contains("1", "cc1a39"))
        assertEquals(true, contains("0abc"))
        assertEquals(false, contains("1", "2"))
    }

    @Test
    fun `reads numbers without letters as hexadecimal`() {
        assertEquals(true, contains("6681152659205225093"))
        assertEquals(false, keys.containsAny(listOf(BigInteger("6681152659205225093"))))
    }

    @Test
    fun `downloads at most once a day`() {
        contains("1")
        contains("1")
        assertEquals(1, downloads)
        pass(days = 1)
        contains("1")
        assertEquals(2, downloads)
    }

    @Test
    fun `is unsure without a list`() {
        for (failure in listOf<() -> String>(
            { throw IOException() },
            { throw SecurityException() },
            { "<html>" },
            { "{}" },
            { """{"entries":{}}""" },
        )) {
            answer = failure
            assertEquals(null, contains("1"))
            assertFalse(cache.exists())
        }
    }

    @Test
    fun `an old list can accuse, but not clear for long`() {
        contains("1")
        answer = { "broken" }
        pass(days = 6)
        assertEquals(false, contains("1"))
        pass(days = 1)
        assertEquals(null, contains("1"))
        assertEquals(true, contains("cc1a39"))
        answer = { LIST }
        assertEquals(false, contains("1"))
    }

    @Test
    fun `does not trust a list from the future`() {
        contains("1")
        answer = { throw IOException() }
        pass(days = -1)
        assertEquals(null, contains("1"))
    }

    @Test
    fun `replaces a damaged cache`() {
        cache.writeText("{")
        cache.setLastModified(now)
        assertEquals(false, contains("1"))
        assertEquals(1, downloads)
    }

    private companion object {
        const val LIST =
            """{"entries":{
                "cc1a39":{"status":"REVOKED","reason":"KEY_COMPROMISE"},
                "abc":{"status":"SUSPENDED","reason":"SOFTWARE_FLAW"},
                "6681152659205225093":{"status":"REVOKED"}
            }}"""
    }
}
