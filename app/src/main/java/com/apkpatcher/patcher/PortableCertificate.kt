package com.apkpatcher.patcher

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.SimpleTimeZone

/**
 * Builds a minimal self-signed X.509 certificate for the portable (file
 * based, exportable) signing identity. Pure JCA/DER — no BouncyCastle
 * dependency — so it also runs in the local JVM harness for verification.
 *
 * The certificate is a v3 leaf with no extensions: apksig only needs the
 * subject, validity window, public key and a valid signature over the TBS
 * block, all of which are produced here.
 */
internal object PortableCertificate {

    // sha256WithRSAEncryption OID 1.2.840.113549.1.1.11, parameters NULL.
    private val SHA256_WITH_RSA_ALG = der(
        0x30,
        der(0x06, byteArrayOf(0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x01, 0x0B)),
        byteArrayOf(0x05, 0x00)
    )

    // CN OID 2.5.4.3
    private val OID_CN = byteArrayOf(0x55, 0x04, 0x03)

    fun createSelfSigned(keyPair: KeyPair, commonName: String, notBeforeMs: Long, notAfterMs: Long): X509Certificate {
        val publicKey = keyPair.public
        val privateKey: PrivateKey = keyPair.private
        val name = der(
            0x30,
            der(
                0x31,
                der(0x30, der(0x06, OID_CN), der(0x0C, commonName.toByteArray(Charsets.UTF_8)))
            )
        )
        val validity = der(
            0x30,
            der(0x18, generalizedTime(notBeforeMs)),
            der(0x18, generalizedTime(notAfterMs))
        )
        // BigInteger encoding is signed two's complement: a positive serial
        // with the high bit set already carries the leading 0x00 byte.
        val serial = BigInteger.valueOf(notBeforeMs.coerceAtLeast(1L))
        val tbs = der(
            0x30,
            der(0xA0, der(0x02, byteArrayOf(2))), // [0] explicit version v3
            der(0x02, serial.toByteArray()),
            SHA256_WITH_RSA_ALG,
            name, // issuer == subject (self-signed)
            validity,
            name, // subject
            publicKey.encoded // SubjectPublicKeyInfo, already DER
        )
        val signer = Signature.getInstance("SHA256withRSA").apply {
            initSign(privateKey)
            update(tbs)
        }
        val certificateBytes = der(
            0x30,
            tbs,
            SHA256_WITH_RSA_ALG,
            der(0x03, byteArrayOf(0) + signer.sign()) // BIT STRING, 0 unused bits
        )
        return CertificateFactory.getInstance("X.509")
            .generateCertificate(certificateBytes.inputStream()) as X509Certificate
    }

    private fun generalizedTime(epochMs: Long): ByteArray {
        val format = SimpleDateFormat("yyyyMMddHHmmss'Z'", Locale.US).apply {
            timeZone = SimpleTimeZone(0, "UTC")
        }
        return format.format(Date(epochMs)).toByteArray(Charsets.US_ASCII)
    }

    /** One DER TLV record: [tag] wrapping [content] with a definite length. */
    private fun der(tag: Int, vararg content: ByteArray): ByteArray {
        val body = ByteArrayOutputStream().apply {
            content.forEach { write(it) }
        }.toByteArray()
        val out = ByteArrayOutputStream()
        out.write(tag)
        writeLength(out, body.size)
        out.write(body)
        return out.toByteArray()
    }

    private fun writeLength(out: ByteArrayOutputStream, length: Int) {
        require(length >= 0)
        if (length < 0x80) {
            out.write(length)
            return
        }
        val lengthBytes = ByteArrayOutputStream().apply {
            var value = length
            while (value > 0) {
                write(value and 0xFF)
                value = value ushr 8
            }
        }.toByteArray().reversedArray()
        out.write(0x80 or lengthBytes.size)
        out.write(lengthBytes)
    }
}
