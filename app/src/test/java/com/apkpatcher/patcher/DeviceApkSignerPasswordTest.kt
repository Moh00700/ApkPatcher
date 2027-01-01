package com.apkpatcher.patcher

import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Password policy for keystores ApkPatcher writes: the signer enforces
 * the same minimum the UI promises, before doing any key generation.
 */
class DeviceApkSignerPasswordTest {

    @Test
    fun shortPasswordIsRejectedBeforeKeyGeneration() {
        assertThrows(IllegalArgumentException::class.java) {
            DeviceApkSigner.createPortableKeystore("short")
        }
    }

    @Test
    fun singleRepeatedCharacterPasswordIsRejected() {
        assertThrows(IllegalArgumentException::class.java) {
            DeviceApkSigner.createPortableKeystore("aaaaaaaa")
        }
    }

    @Test
    fun whitespaceOnlyPasswordIsRejected() {
        assertThrows(IllegalArgumentException::class.java) {
            DeviceApkSigner.createPortableKeystore("        ")
        }
    }

    @Test
    fun strongPasswordPassesValidation() {
        // Validation only (no key generation): must not throw.
        DeviceApkSigner.requireStrongKeystorePassword("correct horse battery staple")
        assertTrue(DeviceApkSigner.MIN_KEYSTORE_PASSWORD_LENGTH >= 8)
    }
}
