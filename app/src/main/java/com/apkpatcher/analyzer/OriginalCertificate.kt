package com.apkpatcher.analyzer

import com.android.apksig.ApkVerifier
import java.io.File
import java.security.MessageDigest

/**
 * Reads the signing certificate the APK is currently signed with (or was
 * signed with, if already patched). Used to tell the user which certificate
 * an app's own signature check expects and to surface it in tamper-check
 * evidence; ApkPatcher re-signs with its test key, so the two will differ.
 */
data class OriginalCertificate(
    val sha256: String,
    val subject: String,
    val issuer: String,
    val scheme: String
)

object CertificateReader {
    fun read(apk: File): OriginalCertificate? = try {
        val result = ApkVerifier.Builder(apk).build().verify()
        val cert = result.signerCertificates.firstOrNull()
        if (cert == null) {
            null
        } else {
            val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
            val sha = digest.joinToString("") { "%02x".format(it) }
            val scheme = when {
                result.isVerifiedUsingV3Scheme -> "v3"
                result.isVerifiedUsingV2Scheme -> "v2"
                result.isVerifiedUsingV1Scheme -> "v1"
                else -> "unverified"
            }
            OriginalCertificate(
                sha256 = sha,
                subject = cert.subjectX500Principal.name,
                issuer = cert.issuerX500Principal.name,
                scheme = scheme
            )
        }
    } catch (_: Throwable) {
        null
    }
}
