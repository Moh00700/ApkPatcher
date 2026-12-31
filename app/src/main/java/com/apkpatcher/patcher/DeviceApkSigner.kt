package com.apkpatcher.patcher

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.android.apksig.ApkSigner
import com.android.apksig.KeyConfig
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.Arrays
import java.util.Date
import javax.security.auth.x500.X500Principal

/**
 * Signs patched APKs. By default this uses a persistent, non-exportable key
 * held by Android Keystore. A user-imported PKCS12 keystore (see
 * [importPkcs12]) takes precedence while it is unlocked in memory, so patched
 * APKs can be signed with a stable, user-controlled release key instead.
 */
internal object DeviceApkSigner {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "com.apkpatcher.device.apk-signing.v1"
    /** Assumed manifest minSdk when it cannot be read; matches our own minSdk. */
    private const val FALLBACK_MANIFEST_SDK = 26
    /** Bound the manifest read so a hostile or corrupt APK cannot exhaust memory. */
    private const val MAX_MANIFEST_BYTES = 16L * 1024 * 1024

    /**
     * Minimum password length for keystores we *write* (portable creation
     * and export), matching the UI's existing 8-character rule. Enforced
     * here as well as in the UI so direct API callers cannot mint a
     * trivially guessable signing key.
     */
    internal const val MIN_KEYSTORE_PASSWORD_LENGTH = 8

    /** Immutable signer snapshot so key, chain and alias can never mix. */
    private data class ImportedSigner(
        val alias: String,
        val privateKey: PrivateKey,
        val certificates: List<X509Certificate>
    )

    @Volatile
    private var importedSigner: ImportedSigner? = null

    /** Alias of the currently unlocked imported keystore, if any. */
    val importedLabel: String?
        get() = importedSigner?.alias

    val isImportedActive: Boolean
        get() = importedSigner != null

    /**
     * Loads a PKCS12 keystore from [bytes] with [password] and makes its first
     * private-key entry the active signer. Returns the alias used. The key
     * material is held only in memory; callers persist the keystore file
     * themselves if they want to unlock it again later.
     */
    fun importPkcs12(bytes: ByteArray, password: String): String {
        // One char-array copy for both uses, zeroed afterwards so the
        // password does not linger in this copy on the heap.
        val passwordChars = password.toCharArray()
        try {
            val ks = KeyStore.getInstance("PKCS12")
            ks.load(ByteArrayInputStream(bytes), passwordChars)
            val alias = ks.aliases()?.toList()?.firstOrNull { ks.isKeyEntry(it) }
                ?: error("No private key entry found in keystore")
            val key = ks.getKey(alias, passwordChars) as? PrivateKey
                ?: error("Private key entry '$alias' could not be opened (wrong password?)")
            val chain = ks.getCertificateChain(alias)?.filterIsInstance<X509Certificate>()
                ?.takeIf { it.isNotEmpty() }
                ?: error("No certificate found for alias '$alias'")
            importedSigner = ImportedSigner(alias, key, chain)
            return alias
        } finally {
            Arrays.fill(passwordChars, '\u0000')
        }
    }

    /** Drops the imported key; signing falls back to the device key. */
    fun clearImported() {
        importedSigner = null
    }

    /**
     * Re-encrypts the currently unlocked imported key (private key + chain)
     * into a fresh PKCS12 protected by [newPassword] and returns its bytes.
     * This is the backup path that survives reinstalls/factory resets: the
     * built-in Android-Keystore device key itself is non-exportable by
     * design (its private key never leaves the Keystore), so only imported
     * or portable keys can be exported.
     */
    fun exportImportedPkcs12(newPassword: String): ByteArray {
        val imported = importedSigner
            ?: error("Unlock an imported or portable keystore first, then export it.")
        return buildPkcs12(imported.alias, imported.privateKey, imported.certificates, newPassword)
    }

    /**
     * Generates a fresh portable (software, file-based) signing identity:
     * an RSA-2048 keypair with a self-signed certificate, packed into a
     * password-protected PKCS12. Returns the alias and the PKCS12 bytes;
     * callers persist the bytes (wrapped, see KeystoreVault) and activate
     * them via [importPkcs12]. Unlike the device key this identity is
     * exportable, so patched APKs stay updatable after reinstall.
     */
    fun createPortableKeystore(password: String): Pair<String, ByteArray> {
        requireStrongKeystorePassword(password)
        val keyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }
            .generateKeyPair()
        val now = System.currentTimeMillis()
        val certificate = PortableCertificate.createSelfSigned(
            keyPair,
            "ApkPatcher Portable Signing",
            now - 86_400_000L,
            now + 30L * 365L * 86_400_000L
        )
        val alias = "apkpatcher-portable"
        return alias to buildPkcs12(alias, keyPair.private, listOf(certificate), password)
    }

    /**
     * Rejects trivially weak passwords for keystores we write (portable
     * creation and export): under [MIN_KEYSTORE_PASSWORD_LENGTH] chars,
     * all-whitespace, or a single repeated character.
     */
    internal fun requireStrongKeystorePassword(password: String) {
        require(
            password.length >= MIN_KEYSTORE_PASSWORD_LENGTH &&
                password.any { !it.isWhitespace() } &&
                password.toSet().size > 1
        ) {
            "Use a keystore password of at least $MIN_KEYSTORE_PASSWORD_LENGTH characters, " +
                "not all whitespace or the same character."
        }
    }

    private fun buildPkcs12(
        alias: String,
        privateKey: PrivateKey,
        certificates: List<X509Certificate>,
        password: String
    ): ByteArray {
        requireStrongKeystorePassword(password)
        // One char-array copy for both uses, zeroed afterwards (see importPkcs12).
        val passwordChars = password.toCharArray()
        try {
            val ks = KeyStore.getInstance("PKCS12")
            ks.load(null, null)
            ks.setKeyEntry(alias, privateKey, passwordChars, certificates.toTypedArray())
            val out = java.io.ByteArrayOutputStream()
            ks.store(out, passwordChars)
            return out.toByteArray()
        } finally {
            Arrays.fill(passwordChars, '\u0000')
        }
    }

    /**
     * SHA-256 fingerprint (colon-separated hex) of the active signing
     * certificate, or null when unavailable. Shown in Settings so users can
     * verify which key signed their patched APKs (and back the .p12 up).
     */
    fun activeCertificateFingerprintSha256(): String? = try {
        val cert = importedSigner?.certificates?.firstOrNull() ?: deviceCertificate()
        cert?.let { fingerprintOf(it.encoded) }
    } catch (_: Throwable) {
        null
    }

    private fun deviceCertificate(): X509Certificate? {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!keyStore.containsAlias(KEY_ALIAS)) return null
        return keyStore.getCertificate(KEY_ALIAS) as? X509Certificate
    }

    private fun fingerprintOf(bytes: ByteArray): String {
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString(":") { "%02X".format(it) }
    }

    private fun importedSignerConfig(): ApkSigner.SignerConfig? {
        val imported = importedSigner ?: return null
        return ApkSigner.SignerConfig.Builder(
            imported.alias,
            KeyConfig.Jca(imported.privateKey),
            imported.certificates
        ).build()
    }

    private fun deviceSignerConfig(): ApkSigner.SignerConfig {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!keyStore.containsAlias(KEY_ALIAS)) createSigningKey()
        val privateKey = keyStore.getKey(KEY_ALIAS, null) as? PrivateKey
            ?: error("Device signing private key is unavailable.")
        val certificate = keyStore.getCertificate(KEY_ALIAS) as? X509Certificate
            ?: error("Device signing certificate is unavailable.")
        return ApkSigner.SignerConfig.Builder(
            KEY_ALIAS, KeyConfig.Jca(privateKey), listOf(certificate)
        ).build()
    }

    fun sign(input: File, output: File, useV1: Boolean = true) {
        require(input.isFile && input.canRead()) { "Input APK is not readable." }
        require(input.canonicalFile != output.canonicalFile) {
            "Input and output APK paths must be different."
        }

        val signer = importedSignerConfig() ?: deviceSignerConfig()

        output.parentFile?.mkdirs()
        if (output.exists() && !output.delete()) {
            error("Could not replace the previous signed APK.")
        }
        try {
            // JAR (v1) signatures are ignored on Android 7+ when v2/v3 are
            // present, and apksig's verifier short-circuits on v1 signer
            // errors even when v2/v3 verify cleanly. Only emit v1 for
            // apps whose minSdk actually needs it (< 24).
            //
            // The signer must also use the APK's own minSdkVersion (which
            // defaults to 1 for splits without a uses-sdk element): forcing
            // 26 makes apksig pick SHA-256 for the v1 signature, which the
            // verifier rejects as unsupported on API 9-17
            // (JAR_SIG_UNSUPPORTED_SIG_ALG, a signer-level error that leaves
            // Result.errors empty while v2/v3 verify), failing verification
            // of correctly signed APKs.
            val inputMinSdk = manifestMinSdk(input)
            val effectiveV1 = useV1 && inputMinSdk < 24
            // Floor the engine at 18 so apksig picks SHA-256 (not SHA-1)
            // for v1: EC keys reject minSdk < 18 outright, and SHA1withRSA
            // signing fails on modern Android security providers
            // ("Failed to sign using SHA1withRSA"). Splits reporting the
            // default minSdk 1 inherit the base APK's real minSdk for
            // v2/v3 purposes, and verifyApk accepts a v1-only failure
            // when v2/v3 verify cleanly.
            val signerMinSdk = inputMinSdk.coerceAtLeast(18)
            ApkSigner.Builder(listOf(signer))
                .setInputApk(input)
                .setOutputApk(output)
                .setV1SigningEnabled(effectiveV1)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setMinSdkVersion(signerMinSdk)
                .build()
                .sign()
            check(output.isFile && output.length() > 0L) {
                "APK signing completed without producing an output file."
            }
        } catch (error: Exception) {
            output.delete()
            // Surface the underlying cause chain: apksig wraps the real
            // failure (unsupported key, algorithm mismatch, ...) as
            // "Failed to sign using signer ..." with details nested in
            // cause(s), which the UI would otherwise hide.
            val messages = mutableListOf<String>()
            var cursor: Throwable? = error
            while (cursor != null) {
                val msg = cursor.message
                if (!msg.isNullOrBlank() && msg !in messages) messages.add(msg)
                cursor = cursor.cause
            }
            if (messages.size > 1) {
                throw IllegalStateException(messages.joinToString(": "))
            }
            throw error
        }
    }

    /** minSdkVersion from the APK manifest, or [FALLBACK_MANIFEST_SDK] if unreadable. */
    private fun manifestMinSdk(input: File): Int = try {
        val manifest = java.util.zip.ZipFile(input).use { zip ->
            val entry = zip.getEntry("AndroidManifest.xml") ?: return@use null
            zip.getInputStream(entry).use { stream ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(64 * 1024)
                var total = 0L
                while (true) {
                    val n = stream.read(buf)
                    if (n < 0) break
                    total += n
                    if (total > MAX_MANIFEST_BYTES) {
                        throw IllegalStateException("AndroidManifest.xml exceeds the safe read limit")
                    }
                    out.write(buf, 0, n)
                }
                out.toByteArray()
            }
        } ?: return FALLBACK_MANIFEST_SDK
        com.android.apksig.apk.ApkUtils.getMinSdkVersionFromBinaryAndroidManifest(
            java.nio.ByteBuffer.wrap(manifest)
        )
    } catch (_: Throwable) {
        FALLBACK_MANIFEST_SDK
    }

    private fun createSigningKey() {
        val now = System.currentTimeMillis()
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setKeySize(2048)
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
            .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
            .setCertificateSubject(X500Principal("CN=ApkPatcher Device Signing"))
            .setCertificateSerialNumber(BigInteger.valueOf(now.coerceAtLeast(1L)))
            .setCertificateNotBefore(Date(now - 86_400_000L))
            .setCertificateNotAfter(Date(now + 30L * 365L * 86_400_000L))
            .setUserAuthenticationRequired(false)
            .build()

        KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_RSA,
            ANDROID_KEYSTORE
        ).apply {
            initialize(spec)
            generateKeyPair()
        }
    }
}
