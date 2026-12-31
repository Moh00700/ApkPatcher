package com.apkpatcher.patcher

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Wraps the stored PKCS12 bytes with an Android-Keystore AES-GCM key so the
 * file at rest in filesDir is useless without this device's Keystore.
 *
 * The PKCS12 itself is still protected by the user's keystore password, so
 * unlocking requires both this device (wrapping key) and the password.
 * Format: magic "APK1" | 1-byte IV length | IV | AES-GCM ciphertext+tag.
 */
internal object KeystoreVault {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val WRAP_ALIAS = "com.apkpatcher.keystore.wrap.v1"
    private val MAGIC = byteArrayOf(0x41, 0x50, 0x4B, 0x31) // "APK1"
    private const val GCM_TAG_BITS = 128

    /** Serializes wrapping-key creation/deletion (cold-start races). */
    private val WRAP_LOCK = Any()

    /**
     * User-facing message when the stored keystore can no longer be
     * unwrapped on this device (wrapping key permanently invalidated by
     * a lock-screen/biometric change, or the stored file is damaged).
     * The wrapped bytes are unrecoverable by design; the fix is always
     * re-importing the .p12 file.
     */
    private const val UNLOCK_FAILED_MESSAGE =
        "The stored signing keystore cannot be unlocked on this device. " +
            "Its protection key may have been reset (for example after a " +
            "lock-screen change) or the stored file is damaged. " +
            "Import your .p12 keystore file again to restore signing."

    /** Stored (wrapped) keystore file name inside filesDir/keystores. */
    const val WRAPPED_FILE_NAME = "imported.p12.wrapped"

    /** Legacy plaintext (password-only) file name from older builds. */
    const val LEGACY_FILE_NAME = "imported.p12"

    fun keystoresDir(filesDir: File): File = File(filesDir, "keystores")

    fun wrappedFile(filesDir: File): File = File(keystoresDir(filesDir), WRAPPED_FILE_NAME)

    fun legacyFile(filesDir: File): File = File(keystoresDir(filesDir), LEGACY_FILE_NAME)

    /** True when either the wrapped or the legacy keystore file exists. */
    fun hasStoredKeystore(filesDir: File): Boolean =
        wrappedFile(filesDir).isFile || legacyFile(filesDir).isFile

    fun isWrapped(bytes: ByteArray): Boolean =
        bytes.size > MAGIC.size && MAGIC.indices.all { bytes[it] == MAGIC[it] }

    fun wrap(plainPkcs12: ByteArray): ByteArray {
        try {
            return wrapOnce(plainPkcs12)
        } catch (e: KeyPermanentlyInvalidatedException) {
            // The wrapping key died (lock-screen/biometric change). The
            // plaintext being wrapped here is fresh (a re-import), so it
            // is safe to drop the dead key, mint a new one, and retry.
            deleteWrappingKey()
            return wrapOnce(plainPkcs12)
        }
    }

    private fun wrapOnce(plainPkcs12: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, wrappingKey())
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plainPkcs12)
        val out = ByteArray(MAGIC.size + 1 + iv.size + ciphertext.size)
        MAGIC.copyInto(out)
        out[MAGIC.size] = iv.size.toByte()
        iv.copyInto(out, MAGIC.size + 1)
        ciphertext.copyInto(out, MAGIC.size + 1 + iv.size)
        return out
    }

    fun unwrap(stored: ByteArray): ByteArray {
        require(isWrapped(stored)) { "Stored keystore is not in wrapped format." }
        val ivLength = stored[MAGIC.size].toInt() and 0xFF
        require(ivLength in 1..64 && MAGIC.size + 1 + ivLength < stored.size) {
            "Stored keystore header is corrupt."
        }
        val iv = stored.copyOfRange(MAGIC.size + 1, MAGIC.size + 1 + ivLength)
        val ciphertext = stored.copyOfRange(MAGIC.size + 1 + ivLength, stored.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        try {
            cipher.init(Cipher.DECRYPT_MODE, wrappingKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
            return cipher.doFinal(ciphertext)
        } catch (e: KeyPermanentlyInvalidatedException) {
            // Wrapping key invalidated (lock-screen/biometric change):
            // the wrapped bytes can never be recovered with a new key.
            throw IllegalStateException(UNLOCK_FAILED_MESSAGE, e)
        } catch (e: AEADBadTagException) {
            // GCM tag mismatch: stored file corrupted/tampered, or it was
            // wrapped under a different (now-replaced) key.
            throw IllegalStateException(UNLOCK_FAILED_MESSAGE, e)
        } catch (e: UnrecoverableKeyException) {
            throw IllegalStateException(UNLOCK_FAILED_MESSAGE, e)
        }
    }

    /**
     * Reads the stored PKCS12 bytes, unwrapping when needed. Returns the
     * plain (password-protected) PKCS12 bytes plus whether they came from the
     * legacy plaintext file (so callers can migrate it to wrapped storage).
     */
    fun readStoredPkcs12(filesDir: File, preferred: File?): Pair<ByteArray, Boolean> {
        val candidates = listOfNotNull(preferred, wrappedFile(filesDir), legacyFile(filesDir))
            .filter { it.isFile }
        require(candidates.isNotEmpty()) { "No stored keystore found." }
        val file = candidates.first()
        val bytes = file.readBytes()
        return if (isWrapped(bytes)) {
            unwrap(bytes) to false
        } else {
            bytes to (file.name == LEGACY_FILE_NAME)
        }
    }

    /**
     * Persists [plainPkcs12] wrapped and removes any legacy plaintext copy.
     * Returns the wrapped file.
     */
    fun writeStoredPkcs12(filesDir: File, plainPkcs12: ByteArray): File {
        val dir = keystoresDir(filesDir).apply { mkdirs() }
        val dest = File(dir, WRAPPED_FILE_NAME)
        val tmp = File(dir, "$WRAPPED_FILE_NAME.tmp")
        try {
            tmp.writeBytes(wrap(plainPkcs12))
            if (!tmp.renameTo(dest) && (!dest.delete() || !tmp.renameTo(dest))) {
                throw IllegalStateException("Could not persist the wrapped keystore.")
            }
        } finally {
            runCatching { tmp.delete() }
        }
        // Only drop the legacy plaintext copy once the wrapped file is complete.
        runCatching { legacyFile(filesDir).delete() }
        return dest
    }

    /**
     * Returns the wrapping key, creating it on first use. Creation is
     * synchronized: without it, two threads racing a cold start could
     * both generate under the same alias, invalidating each other's key
     * mid-operation. An unrecoverable stale entry is deleted first so
     * generation can proceed under the alias.
     */
    private fun wrappingKey(): SecretKey = synchronized(WRAP_LOCK) {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = try {
            keyStore.getKey(WRAP_ALIAS, null) as? SecretKey
        } catch (e: UnrecoverableKeyException) {
            null
        }
        if (existing != null) {
            existing
        } else {
            runCatching { keyStore.deleteEntry(WRAP_ALIAS) }
            val spec = KeyGenParameterSpec.Builder(
                WRAP_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE).apply {
                init(spec)
            }.generateKey()
        }
    }

    /** Drops the wrapping key (e.g. after KeyPermanentlyInvalidatedException on wrap). */
    private fun deleteWrappingKey() {
        synchronized(WRAP_LOCK) {
            runCatching {
                KeyStore.getInstance(ANDROID_KEYSTORE).apply {
                    load(null)
                    deleteEntry(WRAP_ALIAS)
                }
            }
        }
    }
}
