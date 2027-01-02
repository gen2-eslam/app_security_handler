package com.appsecurity.app_security_handler.threats

import com.appsecurity.app_security_handler.detectors.DetectionResult
import com.appsecurity.app_security_handler.detectors.DetectionState.ACTIVE
import com.appsecurity.app_security_handler.detectors.DetectionState.INACTIVE
import com.appsecurity.app_security_handler.detectors.DetectionState.UNKNOWN
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

internal class MemoryDetectorTest {
    private class Probe(
        private val code: CodeCheck? = CodeCheck(emptyList()),
        private val changes: List<String>? = emptyList(),
        private val functions: List<String> = emptyList(),
        private val inMemory: Boolean = false,
        private val broken: String? = null,
    ) : DeviceProbe() {
        private fun <T> answer(
            name: String,
            value: T,
        ): T = if (name == broken) throw UnsatisfiedLinkError() else value

        override fun checkCode() = answer("code", code)

        override fun memoryChanges() = answer("changes", changes)

        override fun changedFunctions() = answer("functions", functions)

        override fun hasLibraryInMemory() = answer("library", inMemory)
    }

    private fun check(probe: DeviceProbe) = MemoryDetector(probe).check()

    private fun unknown(vararg details: String) = DetectionResult(UNKNOWN, details.toList())

    @Test
    fun `reports every kind of change`() {
        assertEquals(DetectionResult(INACTIVE), check(Probe()))
        assertEquals(
            DetectionResult(
                ACTIVE,
                listOf(
                    "code:libc.so", "table:libapp.so", "method:app_security_handler",
                    "library:memory", "hidden:libevil.so",
                ),
            ),
            check(
                Probe(
                    code = CodeCheck(listOf("libc.so")),
                    functions = listOf("table:libapp.so", "method:app_security_handler"),
                    inMemory = true,
                    // The same finding from two sources counts once.
                    changes = listOf("hidden:libevil.so", "method:app_security_handler"),
                ),
            ),
        )
    }

    @Test
    fun `a weak sign alone is no detection, and is not hidden`() {
        assertEquals(
            DetectionResult(INACTIVE, listOf("library:memory", "writableTable:liba.so")),
            check(Probe(inMemory = true, changes = listOf("writableTable:liba.so"))),
        )
        assertEquals(
            DetectionResult(ACTIVE, listOf("writableCode:liba.so", "writableTable:liba.so")),
            check(Probe(changes = listOf("writableCode:liba.so", "writableTable:liba.so"))),
        )
    }

    @Test
    fun `a part that did not run is no good answer`() {
        // As without the native library.
        assertEquals(unknown("noCodeCheck"), check(DeviceProbe()))
        assertEquals(unknown("noMemoryMap"), check(Probe(changes = null)))
        assertEquals(
            unknown("uncheckedCode:libc.so", "writableTable:liba.so"),
            check(
                Probe(
                    code = CodeCheck(emptyList(), listOf("libc.so")),
                    changes = listOf("writableTable:liba.so"),
                ),
            ),
        )
        for (source in listOf("code", "changes", "functions", "library")) {
            assertEquals(unknown("error:UnsatisfiedLinkError"), check(Probe(broken = source)), source)
        }
        for (source in listOf("changes", "functions", "library")) {
            val probe = Probe(code = CodeCheck(listOf("libc.so")), broken = source)
            assertEquals(
                DetectionResult(
                    ACTIVE,
                    listOf("code:libc.so", "unchecked:error:UnsatisfiedLinkError"),
                ),
                check(probe),
                source,
            )
        }
    }

    @Test
    fun `checks that run together share a scan, but not for long`() {
        var time = 0L
        var scans = 0
        val recent = Recent(maxAgeNanos = 10, now = { time }) { ++scans }
        assertEquals(1, recent.get())
        time = 9
        assertEquals(1, recent.get())
        time = 10
        assertEquals(2, recent.get())
    }

    @Test
    fun `a scan that fails is not kept`() {
        var fails = true
        val recent = Recent(now = { 0 }) { if (fails) error("no") else 1 }
        assertFailsWith<IllegalStateException> { recent.get() }
        fails = false
        assertEquals(1, recent.get())
    }

    @Test
    fun `two checks at the same time cause one scan`() {
        val scans = AtomicInteger()
        val recent =
            Recent {
                Thread.sleep(50)
                scans.incrementAndGet()
            }
        val threads = Executors.newFixedThreadPool(4)
        val results = threads.invokeAll(List(4) { Callable { recent.get() } }).map { it.get() }
        threads.shutdown()
        assertEquals(listOf(1, 1, 1, 1), results)
    }
}
