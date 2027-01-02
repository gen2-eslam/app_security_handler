package com.appsecurity.app_security_handler.threats

/**
 * Lets checks that run one after the other share a slow scan.
 *
 * A second caller waits for the first one. An answer older than [maxAgeNanos] is not used, and a
 * scan that fails is not kept.
 */
internal class Recent<T>(
    private val maxAgeNanos: Long = 1_000_000_000,
    private val now: () -> Long = System::nanoTime,
    private val scan: () -> T,
) {
    private var last: Pair<Long, T>? = null

    @Synchronized
    fun get(): T {
        last?.let { (time, value) -> if (now() - time < maxAgeNanos) return value }
        last = null
        // From the start of the scan, because the memory can change while it runs.
        val time = now()
        return scan().also { last = time to it }
    }
}
