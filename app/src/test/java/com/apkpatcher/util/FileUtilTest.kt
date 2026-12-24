package com.apkpatcher.util

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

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
}
