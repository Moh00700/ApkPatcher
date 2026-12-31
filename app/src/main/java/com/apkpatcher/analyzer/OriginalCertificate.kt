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
    val sha256Base64: String,
    val sha1Base64: String,
    val subject: String,
    val issuer: String,
    val scheme: String,
    /** DER encoding of the signing certificate, Base64 (no wrapping). */
    val derBase64: String = ""
)

object CertificateReader {
    fun read(apk: File): OriginalCertificate? = try {
        val result = ApkVerifier.Builder(apk).build().verify()
        // signerCertificates is only populated when the APK verifies overall,
        // so fall back to the clean scheme signers when it does not (e.g. a
        // v1-only failure with v2/v3 verified).
        val cert = result.signerCertificates.firstOrNull()
            ?: result.v3SchemeSigners.firstOrNull { !it.containsErrors() }?.certificate
            ?: result.v31SchemeSigners.firstOrNull { !it.containsErrors() }?.certificate
            ?: result.v2SchemeSigners.firstOrNull { !it.containsErrors() }?.certificate
            ?: result.v1SchemeSigners.firstOrNull { !it.containsErrors() }?.certificate
        if (cert == null) {
            null
        } else {
            val sha256Digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
            val sha1Digest = MessageDigest.getInstance("SHA-1").digest(cert.encoded)
            val sha = sha256Digest.joinToString("") { "%02x".format(it) }
            val scheme = when {
                result.isVerifiedUsingV3Scheme -> "v3"
                result.isVerifiedUsingV2Scheme -> "v2"
                result.isVerifiedUsingV1Scheme -> "v1"
                else -> "unverified"
            }
            OriginalCertificate(
                derBase64 = java.util.Base64.getEncoder().encodeToString(cert.encoded),
                sha256 = sha,
                // java.util.Base64 does not wrap; APK signature digests are short
                // enough that Android's Base64.DEFAULT output differs only by the
                // trailing newline, which callers append when the target method
                // used the default flags.
                sha256Base64 = java.util.Base64.getEncoder().encodeToString(sha256Digest),
                sha1Base64 = java.util.Base64.getEncoder().encodeToString(sha1Digest),
                subject = cert.subjectX500Principal.name,
                issuer = cert.issuerX500Principal.name,
                scheme = scheme
            )
        }
    } catch (_: Throwable) {
        null
    }
}
