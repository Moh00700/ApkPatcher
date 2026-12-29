package com.apkpatcher.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class MemoryWatchdogTest {

    @Test
    fun heapPressureTripsAtLimit() {
        val max = 256L * 1024 * 1024
        assertTrue(MemoryWatchdogLogic.shouldStop((max * 0.92).toLong(), max, 512L * 1024 * 1024))
        assertFalse(MemoryWatchdogLogic.shouldStop((max * 0.91).toLong(), max, 512L * 1024 * 1024))
    }

    @Test
    fun lowSystemMemoryTrips() {
        assertTrue(MemoryWatchdogLogic.shouldStop(1, 0, 32L * 1024 * 1024))
        assertFalse(MemoryWatchdogLogic.shouldStop(1, 0, 256L * 1024 * 1024))
        // Unknown availability (0) is not treated as pressure.
        assertFalse(MemoryWatchdogLogic.shouldStop(1, 0, 0))
    }

    @Test
    fun cacheKeyStableForSameContentAndOptions() {
        val dir = Files.createTempDirectory("scancache").toFile()
        try {
            val a = File(dir, "base.apk").apply { writeBytes(byteArrayOf(1, 2, 3)) }
            val b = File(dir, "split.apk").apply { writeBytes(byteArrayOf(4, 5)) }
            val key1 = ScanCacheKey.compute(listOf(a, b), analyzerVersion = 4, includeThirdParty = false)
            val key2 = ScanCacheKey.compute(listOf(b, a), analyzerVersion = 4, includeThirdParty = false)
            assertEquals(key1, key2)
            assertEquals(64, key1.length)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun cacheKeyChangesWithContentOptionsAndVersion() {
        val dir = Files.createTempDirectory("scancache").toFile()
        try {
            val a = File(dir, "base.apk").apply { writeBytes(byteArrayOf(1, 2, 3)) }
            val base = ScanCacheKey.compute(listOf(a), 4, false)
            a.writeBytes(byteArrayOf(1, 2, 4))
            assertNotEquals(base, ScanCacheKey.compute(listOf(a), 4, false))
            assertNotEquals(base, ScanCacheKey.compute(listOf(a), 4, true))
            assertNotEquals(base, ScanCacheKey.compute(listOf(a), 5, false))
        } finally {
            dir.deleteRecursively()
        }
    }
}
