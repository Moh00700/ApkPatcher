package com.apkpatcher.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.file.Files

class FileUtilTest {

    @get:Rule val temp = TemporaryFolder()

    private fun stamped(name: String, stamp: Long, mtime: Long): File =
        File(temp.root, name).apply {
            writeBytes(byteArrayOf(1))
            setLastModified(mtime)
            check(stamp > 0)
        }

    @Test
    fun pruneKeepsThreeNewestStampsAndNewestByMtime() {
        val old = stamped("patched-100.apk", 100, 1_000L)
        val mid = stamped("myapp-patched-200.apk", 200, 2_000L)
        val new1 = stamped("patched-300.apks", 300, 3_000L)
        val new2 = stamped("base-400.apk", 400, 4_000L)
        val new3 = stamped("patched-500.apks", 500, 5_000L)
        // Clock-skew case: newest by mtime but smallest stamp.
        val skewedNewest = stamped("skewed-patched-50.apk", 50, 9_000L)
        val unstamped = File(temp.root, "patched-notes.txt").apply {
            writeBytes(byteArrayOf(1))
            setLastModified(500L)
        }
        val unrelated = File(temp.root, "keepme.txt").apply { writeBytes(byteArrayOf(1)) }

        FileUtil.pruneOldOutputs(temp.root, keep = 3)

        assertFalse(old.exists())
        assertFalse(mid.exists())
        assertTrue(new1.exists())
        assertTrue(new2.exists())
        assertTrue(new3.exists())
        assertTrue(skewedNewest.exists())
        assertTrue(unstamped.exists())
        assertTrue(unrelated.exists())
    }

    @Test
    fun pruneWithFewerRunsDeletesNothing() {
        val a = stamped("patched-100.apk", 100, 1_000L)
        val b = stamped("app-patched-200.apks", 200, 2_000L)
        FileUtil.pruneOldOutputs(temp.root, keep = 3)
        assertTrue(a.exists())
        assertTrue(b.exists())
    }
    @Test
    fun directorySizeBytesSumsNestedFiles() {
        val dir = Files.createTempDirectory("fileutil-size").toFile()
        try {
            File(dir, "a.bin").writeBytes(ByteArray(100))
            val sub = File(dir, "sub").apply { mkdirs() }
            File(sub, "b.bin").writeBytes(ByteArray(23))
            assertEquals(123L, FileUtil.directorySizeBytes(dir))
            assertEquals(0L, FileUtil.directorySizeBytes(File(dir, "missing")))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun cleanStaleCacheRemovesOldWorkDirsIncludingRouteAndDryRun() {
        val dir = Files.createTempDirectory("fileutil-stale").toFile()
        try {
            val old = System.currentTimeMillis() - 120_000
            fun workDir(name: String, oldFile: Boolean): File {
                val f = File(dir, name).apply { mkdirs() }
                File(f, "inner.bin").writeBytes(ByteArray(4))
                if (oldFile) f.setLastModified(old)
                return f
            }
            val staleRoute = workDir("route_123", oldFile = true)
            val staleDry = workDir("dryrun_456", oldFile = true)
            val staleBundle = workDir("bundle_789", oldFile = true)
            val freshRoute = workDir("route_fresh", oldFile = false)
            val unrelated = workDir("important", oldFile = true)

            FileUtil.cleanStaleCache(dir, maxAgeMs = 60_000)

            assertFalse(staleRoute.exists())
            assertFalse(staleDry.exists())
            assertFalse(staleBundle.exists())
            assertTrue(freshRoute.exists())
            assertTrue(unrelated.exists())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun pruneOldOutputsKeepsNewestThreeStampGroups() {
        val dir = Files.createTempDirectory("fileutil-prune").toFile()
        try {
            val names = listOf(
                "patched-100.apk",
                "app-patched-200.apk",
                "patched-300.apk",
                "app-patched-400.apk",
                "patched-400.apks",
                "notes.txt"
            )
            names.forEach { File(dir, it).writeBytes(ByteArray(1)) }

            FileUtil.pruneOldOutputs(dir, keep = 3)

            assertFalse(File(dir, "patched-100.apk").exists())
            assertTrue(File(dir, "app-patched-200.apk").exists())
            assertTrue(File(dir, "patched-300.apk").exists())
            assertTrue(File(dir, "app-patched-400.apk").exists())
            assertTrue(File(dir, "patched-400.apks").exists())
            assertTrue(File(dir, "notes.txt").exists())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun clearCacheContentsEmptiesDirAndReportsFreedBytes() {
        val dir = Files.createTempDirectory("fileutil-clear").toFile()
        try {
            File(dir, "a.bin").writeBytes(ByteArray(50))
            File(dir, "b.bin").writeBytes(ByteArray(70))
            val freed = FileUtil.clearCacheContents(dir)
            assertEquals(120L, freed)
            assertEquals(0L, FileUtil.directorySizeBytes(dir))
        } finally {
            dir.deleteRecursively()
        }
    }
}
