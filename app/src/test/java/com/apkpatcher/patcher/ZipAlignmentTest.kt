package com.apkpatcher.patcher

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Regression tests for [ApkPatcher.alignmentCheck]: the verifier must
 * demand the same 16 KB native-library alignment the repacker writes.
 * A `.so` aligned only to 4 KB used to pass verification silently.
 */
class ZipAlignmentTest {

    private fun putU16(buf: ByteArray, off: Int, value: Int) {
        buf[off] = (value and 0xFF).toByte()
        buf[off + 1] = ((value ushr 8) and 0xFF).toByte()
    }

    private fun putU32(buf: ByteArray, off: Int, value: Int) {
        putU16(buf, off, value)
        putU16(buf, off + 2, value ushr 16)
    }

    /**
     * Hand-builds a one-entry ZIP whose single STORED entry
     * (`lib/arm64-v8a/libx.so`, local header at offset 0) has its data at
     * exactly [soDataOffset], padding with a local extra field. Only the
     * fields [ApkPatcher.alignmentCheck] reads are populated.
     */
    private fun storedSoApk(soDataOffset: Int): File {
        val name = "lib/arm64-v8a/libx.so".toByteArray(Charsets.UTF_8)
        val extraLen = soDataOffset - 30 - name.size
        require(extraLen >= 0) { "soDataOffset too small for a local header" }
        val dataLen = 4
        val centralOff = soDataOffset + dataLen
        val centralSize = 46 + name.size
        val eocdOff = centralOff + centralSize
        val bytes = ByteArray(eocdOff + 22)

        // Local file header.
        putU32(bytes, 0, 0x04034b50)
        putU16(bytes, 26, name.size)
        putU16(bytes, 28, extraLen)
        name.copyInto(bytes, 30)

        // Central directory entry (method STORED at +10, local offset 0 at +42).
        putU32(bytes, centralOff, 0x02014b50)
        putU16(bytes, centralOff + 10, 0)
        putU32(bytes, centralOff + 20, dataLen)
        putU32(bytes, centralOff + 24, dataLen)
        putU16(bytes, centralOff + 28, name.size)
        putU32(bytes, centralOff + 42, 0)
        name.copyInto(bytes, centralOff + 46)

        // End of central directory (1 entry at +8/+10, directory at +16).
        putU32(bytes, eocdOff, 0x06054b50)
        putU16(bytes, eocdOff + 8, 1)
        putU16(bytes, eocdOff + 10, 1)
        putU32(bytes, eocdOff + 12, centralSize)
        putU32(bytes, eocdOff + 16, centralOff)

        val file = File.createTempFile("align-" + soDataOffset, ".apk")
        file.writeBytes(bytes)
        return file
    }

    @Test
    fun nativeLibAlignedTo16KbPasses() {
        val apk = storedSoApk(16384)
        try {
            val check = ApkPatcher.alignmentCheck(apk)
            assertTrue("expected alignment ok for 16 KB-aligned .so, got: $check",
                check.startsWith("alignment ok"))
        } finally {
            apk.delete()
        }
    }

    @Test
    fun nativeLibAlignedOnlyTo4KbFails() {
        val apk = storedSoApk(4096)
        try {
            val check = ApkPatcher.alignmentCheck(apk)
            assertTrue("expected alignment warning for 4 KB-only .so, got: $check",
                check.startsWith("alignment warning"))
            assertTrue("warning should name the entry, got: $check",
                check.contains("lib/arm64-v8a/libx.so"))
            assertTrue("warning should demand 16384, got: $check",
                check.contains("16384"))
        } finally {
            apk.delete()
        }
    }
}
