package com.apkpatcher.analyzer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class EncryptedAssetInspectorTest {

    @Test
    fun detectsBase64Payload() {
        val decoded = """{"ok":true,"n":1,"premium":"check"}""".toByteArray()
        val encoded = Base64.getEncoder().encodeToString(decoded)
        val bytes = encoded.toByteArray()
        val inspection = EncryptedAssetInspector.inspect(bytes, "config/premium.bin")
        assertTrue(inspection.base64)
        assertTrue(inspection.summary.contains("Base64"))
        assertTrue(inspection.notes.any { it.contains("base64 text") })
    }

    @Test
    fun detectsSingleByteXorKey() {
        val plain = """{"premium":true,"trial":"unlock","vip":true} """.repeat(6)
        val target = plain.toByteArray()
        val sample = ByteArray(target.size) { (target[it].toInt() xor 0xAA).toByte() }
        val inspection = EncryptedAssetInspector.inspect(sample, "secrets/premium.dat")
        assertEquals(0xAA, inspection.xorKey)
        assertTrue(inspection.notes.any { it.contains("single-byte XOR") })
    }

    @Test
    fun detectsSaltedHeader() {
        val bytes = ByteArray(32) { 0 }
        val header = "Salted__".toByteArray()
        header.copyInto(bytes)
        val inspection = EncryptedAssetInspector.inspect(bytes, "secrets/locked.bin")
        assertTrue(inspection.notes.any { it.contains("Salted__") })
    }

    @Test
    fun plainBinaryIsNotReportedAsEncrypted() {
        val bytes = ByteArray(50) { (it % 251).toByte() }
        val inspection = EncryptedAssetInspector.inspect(bytes, "assets/data.bin")
        assertFalse(inspection.base64)
        assertEquals(null, inspection.xorKey)
        assertFalse(inspection.blockCipher)
    }
}
