package com.apkpatcher.util

/**
 * Memory-pressure policy for long scans. The dex scanner streams dex
 * files one at a time, but a hostile or huge bundle can still spike
 * the process heap and get the whole app killed by LMK before the
 * partial-results checkpoint runs. The watchdog stops the scan early
 * (partial findings are already persisted) when either the process
 * heap is nearly exhausted or system-wide available memory is low.
 */
object MemoryWatchdogLogic {
    /** Stop when used heap reaches this fraction of the process max heap. */
    const val HEAP_FRACTION_LIMIT = 0.92f

    /** Stop when system available memory drops below this many bytes. */
    const val MIN_AVAILABLE_BYTES: Long = 96L * 1024 * 1024

    fun shouldStop(usedHeapBytes: Long, maxHeapBytes: Long, availableBytes: Long): Boolean {
        if (maxHeapBytes > 0 && usedHeapBytes.toFloat() / maxHeapBytes.toFloat() >= HEAP_FRACTION_LIMIT) {
            return true
        }
        return availableBytes in 1 until MIN_AVAILABLE_BYTES
    }
}
