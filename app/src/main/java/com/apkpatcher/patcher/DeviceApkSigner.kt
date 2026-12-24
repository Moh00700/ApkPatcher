package com.apkpatcher.patcher

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.android.apksig.ApkSigner
import com.android.apksig.KeyConfig
import java.io.ByteArrayInputStream
import java.io.File
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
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
    private const val MIN_SUPPORTED_SDK = 26

    @Volatile
    private var importedPrivateKey: PrivateKey? = null

    @Volatile
    private var importedCertificates: List<X509Certificate>? = null

    @Volatile
    private var importedAlias: String? = null

    /** Alias of the currently unlocked imported keystore, if any. */
    var importedLabel: String? = null
        private set

    val isImportedActive: Boolean
        get() = importedPrivateKey != null

    /**
     * Loads a PKCS12 keystore from [bytes] with [password] and makes its first
     * private-key entry the active signer. Returns the alias used. The key
     * material is held only in memory; callers persist the keystore file
     * themselves if they want to unlock it again later.
     */
    fun importPkcs12(bytes: ByteArray, password: String): String {
        val ks = KeyStore.getInstance("PKCS12")
        ks.load(ByteArrayInputStream(bytes), password.toCharArray())
        val alias = ks.aliases()?.toList()?.firstOrNull { ks.isKeyEntry(it) }
            ?: error("No private key entry found in keystore")
        val key = ks.getKey(alias, password.toCharArray()) as? PrivateKey
            ?: error("Private key entry '$alias' could not be opened (wrong password?)")
        val chain = ks.getCertificateChain(alias)?.filterIsInstance<X509Certificate>()
            ?.takeIf { it.isNotEmpty() }
            ?: error("No certificate found for alias '$alias'")
        importedPrivateKey = key
        importedCertificates = chain
        importedAlias = alias
        importedLabel = alias
        return alias
    }

    /** Drops the imported key; signing falls back to the device key. */
    fun clearImported() {
        importedPrivateKey = null
        importedCertificates = null
        importedAlias = null
        importedLabel = null
    }

    private fun importedSignerConfig(): ApkSigner.SignerConfig? {
        val key = importedPrivateKey ?: return null
        val certs = importedCertificates ?: return null
        val alias = importedAlias ?: return null
        return ApkSigner.SignerConfig.Builder(alias, KeyConfig.Jca(key), certs).build()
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
            val effectiveV1 = useV1 && manifestMinSdk(input) < 24
            ApkSigner.Builder(listOf(signer))
                .setInputApk(input)
                .setOutputApk(output)
                .setV1SigningEnabled(effectiveV1)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setMinSdkVersion(MIN_SUPPORTED_SDK)
                .build()
                .sign()
            check(output.isFile && output.length() > 0L) {
                "APK signing completed without producing an output file."
            }
        } catch (error: Exception) {
            output.delete()
            throw error
        }
    }

    /** minSdkVersion from the APK manifest, or [MIN_SUPPORTED_SDK] if unreadable. */
    private fun manifestMinSdk(input: File): Int = try {
        val manifest = java.util.zip.ZipFile(input).use { zip ->
            zip.getEntry("AndroidManifest.xml")
                ?.let { zip.getInputStream(it).readBytes() }
        } ?: return MIN_SUPPORTED_SDK
        com.android.apksig.apk.ApkUtils.getMinSdkVersionFromBinaryAndroidManifest(
            java.nio.ByteBuffer.wrap(manifest)
        )
    } catch (_: Throwable) {
        MIN_SUPPORTED_SDK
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
