package com.apkpatcher.patcher

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.android.apksig.ApkSigner
import java.io.File
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.Date
import javax.security.auth.x500.X500Principal

/** Signs patched APKs with a persistent, non-exportable key held by Android Keystore. */
internal object DeviceApkSigner {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "com.apkpatcher.device.apk-signing.v1"
    private const val MIN_SUPPORTED_SDK = 26

    fun sign(input: File, output: File, useV1: Boolean = true) {
        require(input.isFile && input.canRead()) { "Input APK is not readable." }
        require(input.canonicalFile != output.canonicalFile) {
            "Input and output APK paths must be different."
        }

        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!keyStore.containsAlias(KEY_ALIAS)) createSigningKey()

        val privateKey = keyStore.getKey(KEY_ALIAS, null) as? PrivateKey
            ?: error("Device signing private key is unavailable.")
        val certificate = keyStore.getCertificate(KEY_ALIAS) as? X509Certificate
            ?: error("Device signing certificate is unavailable.")
        val signer = ApkSigner.SignerConfig.Builder(
            KEY_ALIAS, privateKey, listOf(certificate)
        ).build()

        output.parentFile?.mkdirs()
        if (output.exists() && !output.delete()) {
            error("Could not replace the previous signed APK.")
        }
        try {
            ApkSigner.Builder(listOf(signer))
                .setInputApk(input)
                .setOutputApk(output)
                .setV1SigningEnabled(useV1)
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
