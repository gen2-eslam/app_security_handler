package com.appsecurity.app_security_handler.ipc

import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.EventChannel

/** Tells Dart that native code rejected a request. It sends the rules and never the values. */
object RejectedRequests {
    internal val queue by lazy {
        val handler = Handler(Looper.getMainLooper())
        RejectedRequestQueue { handler.post(it) }
    }

    /**
     * Can be called on every thread and before Flutter runs. An allowed decision is ignored.
     * Of many at once only the first are kept, so that another app cannot fill the memory.
     */
    @JvmStatic
    fun report(decision: RequestDecision) {
        if (!decision.isAllowed) queue.add(decision)
    }
}

/** Keeps the rejections until someone listens. */
internal class RejectedRequestQueue(
    private val runOnMainThread: (Runnable) -> Unit,
) {
    private val waiting = ArrayDeque<Map<String, Any>>()
    private var isScheduled = false

    /** One for each Flutter engine. Only used on the main thread. */
    private val listeners = mutableSetOf<(Map<String, Any>) -> Unit>()

    fun add(decision: RequestDecision) {
        synchronized(waiting) {
            if (waiting.size >= MAX_WAITING) return
            waiting.add(decision.toMap())
            if (isScheduled) return
            isScheduled = true
        }
        runOnMainThread(::send)
    }

    fun addListener(listener: (Map<String, Any>) -> Unit) {
        listeners.add(listener)
        send()
    }

    fun removeListener(listener: (Map<String, Any>) -> Unit) {
        listeners.remove(listener)
    }

    private fun send() {
        val events =
            synchronized(waiting) {
                isScheduled = false
                if (listeners.isEmpty()) return
                waiting.toList().also { waiting.clear() }
            }
        // A copy, because a listener can stop while it gets an event.
        for (listener in listeners.toList()) events.forEach(listener)
    }

    companion object {
        const val MAX_WAITING = 20
    }
}

internal class RejectedRequestStreamHandler(
    private val queue: () -> RejectedRequestQueue = { RejectedRequests.queue },
) : EventChannel.StreamHandler {
    private var listener: ((Map<String, Any>) -> Unit)? = null

    override fun onListen(
        arguments: Any?,
        events: EventChannel.EventSink,
    ) {
        stop()
        listener = { event: Map<String, Any> -> events.success(event) }.also(queue()::addListener)
    }

    override fun onCancel(arguments: Any?) = stop()

    /** Also call it when the engine ends, which does not cancel the stream. */
    fun stop() {
        listener?.let(queue()::removeListener)
        listener = null
    }
}
