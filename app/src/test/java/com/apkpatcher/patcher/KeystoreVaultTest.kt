package com.apkpatcher.patcher

import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Header-level vault checks that do not need a device keystore. The
 * unwrap failure paths that need AndroidKeyStore (invalidated key, GCM
 * tag mismatch) surface as IllegalStateException with a re-import
 * message instead of raw crypto errors.
 */
class KeystoreVaultTest {

    @Test
    fun unwrapRejectsNonWrappedBytes() {
        val error = assertThrows(IllegalArgumentException::class.java) {
            KeystoreVault.unwrap(byteArrayOf(1, 2, 3, 4, 5, 6))
        }
        assertTrue(error.message.orEmpty().contains("not in wrapped format"))
    }

    @Test
    fun unwrapRejectsCorruptIvLength() {
        // Valid magic, IV length byte claims 64 but the payload is shorter.
        val stored = byteArrayOf(0x41, 0x50, 0x4B, 0x31, 64, 1, 2, 3)
        val error = assertThrows(IllegalArgumentException::class.java) {
            KeystoreVault.unwrap(stored)
        }
        assertTrue(error.message.orEmpty().contains("corrupt"))
    }
}
