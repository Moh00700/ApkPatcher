package com.apkpatcher.analyzer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression tests for the untrusted string-count guard in
 * [ApkAnalyzer.parseStringPool]: the count comes straight from the APK
 * and must never size an allocation before being bounded by the chunk
 * that actually contains the offsets array.
 */
class AxmlStringPoolTest {

    private fun putU16(buf: ByteArray, off: Int, value: Int) {
        buf[off] = (value and 0xFF).toByte()
        buf[off + 1] = ((value ushr 8) and 0xFF).toByte()
    }

    private fun putU32(buf: ByteArray, off: Int, value: Int) {
        putU16(buf, off, value)
        putU16(buf, off + 2, value ushr 16)
    }

    /** Binary XML doc holding one string-pool chunk claiming [stringCount] strings. */
    private fun axmlWithStringCount(stringCount: Int, chunkSize: Int = 28): ByteArray {
        val data = ByteArray(8 + chunkSize)
        putU16(data, 0, 0x0003) // RES_XML_TYPE
        putU16(data, 2, 8) // header size
        putU32(data, 4, data.size)
        val chunk = 8
        putU16(data, chunk, 0x0001) // RES_STRING_POOL_TYPE
        putU16(data, chunk + 2, 28) // header size
        putU32(data, chunk + 4, chunkSize)
        putU32(data, chunk + 8, stringCount)
        putU32(data, chunk + 12, 0) // style count
        putU32(data, chunk + 16, 0x100) // UTF-8 flag
        putU32(data, chunk + 20, 32) // strings start (rel. chunk)
        putU32(data, chunk + 24, 0) // styles start
        return data
    }

    @Test
    fun hugeStringCountIsRejectedWithoutAllocating() {
        val data = axmlWithStringCount(0x3FFFFFFF)
        assertTrue(ApkAnalyzer.parseStringPool(data).isEmpty())
    }

    @Test
    fun wrappedNegativeStringCountIsRejected() {
        val data = axmlWithStringCount(-1) // 0xFFFFFFFF as u32 bits
        assertTrue(ApkAnalyzer.parseStringPool(data).isEmpty())
    }

    @Test
    fun validSingleStringPoolStillParses() {
        // One UTF-8 string "hello": offsets[0]=0, charLen=5, byteLen=5.
        val chunkSize = 28 + 4 + 8
        val data = axmlWithStringCount(stringCount = 1, chunkSize = chunkSize)
        putU32(data, 8 + 28, 0) // offsets[0] = 0 (already zero, kept explicit)
        val strAt = 8 + 32
        data[strAt] = 5
        data[strAt + 1] = 5
        "hello".toByteArray(Charsets.UTF_8).copyInto(data, strAt + 2)
        assertEquals(listOf("hello"), ApkAnalyzer.parseStringPool(data))
    }
}
