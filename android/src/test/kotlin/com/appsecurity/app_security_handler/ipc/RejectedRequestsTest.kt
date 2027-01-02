package com.appsecurity.app_security_handler.ipc

import io.flutter.plugin.common.EventChannel
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

internal class RejectedRequestsTest {
    private val mainThread = mutableListOf<Runnable>()
    private val queue = RejectedRequestQueue { synchronized(mainThread) { mainThread.add(it) } }

    private fun runMainThread() {
        while (mainThread.isNotEmpty()) mainThread.removeAt(0).run()
    }

    private class Sink : EventChannel.EventSink {
        val events = mutableListOf<Any?>()

        override fun success(event: Any?) {
            events.add(event)
        }

        override fun error(
            code: String?,
            message: String?,
            details: Any?,
        ) = throw AssertionError()

        override fun endOfStream() = throw AssertionError()
    }

    private val action =
        RequestDecision(RequestKind.EXTERNAL_REQUEST, setOf(RejectionReason.ACTION))
    private val actionEvent = mapOf("kind" to "externalRequest", "reasons" to listOf("action"))

    @Test
    fun `a rejection waits until Dart listens and is sent once`() {
        queue.add(action)
        runMainThread()
        val sink = Sink()
        val handler = RejectedRequestStreamHandler { queue }
        handler.onListen(null, sink)
        assertEquals(listOf<Any?>(actionEvent), sink.events)

        queue.add(RequestDecision(RequestKind.CALLER, setOf(RejectionReason.CALLER_UNKNOWN)))
        // Never on the thread of the caller.
        assertEquals(1, sink.events.size)
        runMainThread()
        assertEquals(
            mapOf("kind" to "caller", "reasons" to listOf("callerUnknown")),
            sink.events.last(),
        )
        assertEquals(2, sink.events.size)
    }

    @Test
    fun `every engine gets it until it ends`() {
        val sinks = List(2) { Sink() }
        val handlers = sinks.map { sink ->
            RejectedRequestStreamHandler { queue }.also { it.onListen(null, sink) }
        }
        queue.add(action)
        runMainThread()
        assertEquals(listOf(1, 1), sinks.map { it.events.size })

        handlers[0].stop()
        handlers[0].onCancel(null)
        queue.add(action)
        runMainThread()
        assertEquals(listOf(1, 2), sinks.map { it.events.size })
    }

    @Test
    fun `many rejections from many threads stay few`() {
        List(8) { thread { repeat(1000) { queue.add(action) } } }.forEach { it.join() }
        assertEquals(1, mainThread.size)
        runMainThread()
        val sink = Sink()
        RejectedRequestStreamHandler { queue }.onListen(null, sink)
        assertEquals(RejectedRequestQueue.MAX_WAITING, sink.events.size)
        queue.add(action)
        runMainThread()
        assertEquals(RejectedRequestQueue.MAX_WAITING + 1, sink.events.size)
    }

    @Test
    fun `the text of a decision names only the rules`() {
        assertEquals("RequestDecision(externalRequest: action)", action.toString())
        assertTrue(RequestDecision(RequestKind.CALLER, emptySet()).isAllowed)
        // An allowed one does not need Android at all.
        RejectedRequests.report(RequestDecision(RequestKind.CALLER, emptySet()))
    }
}
