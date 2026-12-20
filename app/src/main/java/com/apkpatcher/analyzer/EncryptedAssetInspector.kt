package com.apkpatcher.analyzer

import java.util.Base64
import kotlin.math.ln

/**
 * Lightweight, offline heuristics for binary assets that look encrypted.
 *
 * This is deliberately not a decryptor: app-specific keys, IVs and KDFs cannot
 * be guessed reliably. It identifies common encodings (Base64, single-byte XOR,
 * OpenSSL salted blocks, block-cipher-aligned payloads, compressed containers)
 * and surfaces a readable preview so a human can finish the job with the key
 * found in dex/native code.
 */
object EncryptedAssetInspector {
    private const val SAMPLE_LIMIT = 64 * 1024
    private const val XOR_SAMPLE = 8 * 1024
    private const val PREVIEW_LIMIT = 80
    private val BASE64_TEXT = Regex("^[A-Za-z0-9+/\\r\\n\\t =]+={0,2}$")
    private val INTERESTING = listOf(
        "premium", "vip", "subscription", "subscri", "license", "licence",
        "entitlement", "purchase", "purchased", "paywall", "unlock", "trial",
        "\"pro\"", "ispro", "ispremium", "true", "false"
    )

    data class Inspection(
        val summary: String,
        val notes: List<String>,
        val base64: Boolean = false,
        val xorKey: Int? = null,
        val blockCipher: Boolean = false,
        val entropy: Double = 0.0
    )

    fun inspect(bytes: ByteArray, name: String = "", declaredSize: Long = bytes.size.toLong()): Inspection {
        if (bytes.isEmpty()) {
            return Inspection("empty asset", listOf("empty asset"))
        }
        val sample = if (bytes.size > SAMPLE_LIMIT) bytes.copyOfRange(0, SAMPLE_LIMIT) else bytes
        val notes = ArrayList<String>()
        val entropy = shannon(sample)
        val printable = printableRatio(sample)
        val lowerName = name.lowercase()

        var base64 = false
        if (printable >= 0.95) {
            val text = String(sample, Charsets.US_ASCII)
            val compact = text.filterNot { it.isWhitespace() }
            if (compact.length >= 24 && compact.length % 4 == 0 && BASE64_TEXT.matches(text)) {
                val decoded = runCatching { Base64.getDecoder().decode(compact) }.getOrNull()
                if (decoded != null && decoded.size >= 12) {
                    val decodedPrintable = printableRatio(decoded)
                    val decodedPreview = preview(decoded)
                    if (decodedPrintable >= 0.65 || decodedPreview.contains("{") ||
                        decodedPreview.contains("\"") || shannon(decoded) >= 4.5
                    ) {
                        base64 = true
                        notes.add(
                            "base64 text: decodes to ${decoded.size} byte(s), preview \"$decodedPreview\""
                        )
                    }
                }
            }
        }

        val salted = sample.size >= 8 &&
            String(sample, 0, 8, Charsets.ISO_8859_1) == "Salted__"
        if (salted) {
            notes.add("OpenSSL \"Salted__\" header: AES with a password-derived key (need the passphrase/KDF)")
        }

        var xorKey: Int? = null
        if (!base64 && !salted && printable < 0.90) {
            val candidateKey = bestXorKey(sample)
            if (candidateKey != null) {
                xorKey = candidateKey
                val decoded = xorDecode(sample, candidateKey, minOf(sample.size, XOR_SAMPLE))
                notes.add(
                    "single-byte XOR candidate: key 0x${candidateKey.toString(16).padStart(2, '0')} " +
                        "(printable ${(printableRatio(decoded) * 100).toInt()}%, preview \"${preview(decoded)}\")"
                )
            }
        }

        val compressed = sample.size >= 2 && (
            ((sample[0].toInt() and 0xFF) == 0x1F && (sample[1].toInt() and 0xFF) == 0x8B) ||
                ((sample[0].toInt() and 0xFF) == 0x78 &&
                    (sample[1].toInt() and 0xFF) in listOf(0x01, 0x5E, 0x9C, 0xDA))
            )
        if (compressed) {
            notes.add("zlib/gzip header detected — this is compressed data, not necessarily encrypted")
        }

        val blockCipher = declaredSize >= 32 && declaredSize % 16 == 0L && !compressed
        if (blockCipher) {
            notes.add("size $declaredSize is a multiple of 16 bytes — consistent with AES-CBC/ECB or another block cipher")
        }

        if (entropy >= 7.5) {
            notes.add("high entropy: %.2f bits/byte (compressed or encrypted)".format(entropy))
        } else if (entropy < 4.5 && printable >= 0.85) {
            notes.add("mostly printable text: %.2f bits/byte".format(entropy))
        }
        if (lowerName.endsWith(".aes") || lowerName.endsWith(".enc") ||
            lowerName.endsWith(".encrypted")
        ) {
            notes.add("filename suggests an encrypted container")
        }
        if (notes.isEmpty()) notes.add("binary payload with no common encoding signature")

        val kinds = ArrayList<String>()
        if (base64) kinds.add("Base64 text")
        val detectedXor = xorKey
        if (detectedXor != null) {
            kinds.add("single-byte XOR (key 0x${detectedXor.toString(16).padStart(2, '0')})")
        }
        if (salted) kinds.add("OpenSSL salted AES")
        if (compressed) kinds.add("compressed container")
        if (blockCipher && !salted) kinds.add("block-cipher-aligned")
        if (kinds.isEmpty() && entropy >= 7.5) kinds.add("high-entropy binary")
        val summary = if (kinds.isEmpty()) "binary/unknown encoding" else kinds.joinToString(" + ")

        return Inspection(
            summary = summary,
            notes = notes,
            base64 = base64,
            xorKey = xorKey,
            blockCipher = blockCipher,
            entropy = entropy
        )
    }

    private fun bestXorKey(sample: ByteArray): Int? {
        val length = minOf(sample.size, XOR_SAMPLE)
        if (length < 16) return null
        var bestKey = -1
        var bestScore = 0.0
        val scratch = ByteArray(length)
        for (key in 1..255) {
            var printable = 0
            var textish = 0
            for (i in 0 until length) {
                val v = (sample[i].toInt() xor key) and 0xFF
                scratch[i] = v.toByte()
                if (v == 9 || v == 10 || v == 13 || v in 0x20..0x7E) printable++
                if (v == 0x20 || v in 0x30..0x39 || v in 0x41..0x5A || v in 0x61..0x7A) textish++
            }
            val ratio = printable.toDouble() / length
            if (ratio < 0.78) continue
            val textRatio = textish.toDouble() / length
            if (textRatio < 0.5) continue
            val text = String(scratch, Charsets.ISO_8859_1).lowercase()
            // Require some structure so arbitrary high-entropy binaries are not flagged.
            val structured = text.contains(' ') ||
                (text.contains('{') && (text.contains(':') || text.contains('"')))
            if (!structured) continue
            var score = ratio * 0.3 + textRatio * 0.7
            if (text.contains('{')) score += 0.04
            if (text.contains(':')) score += 0.02
            for (term in INTERESTING) {
                if (text.contains(term)) score += 0.06
            }
            if (score > bestScore) {
                bestScore = score
                bestKey = key
            }
        }
        return if (bestScore >= 0.6) bestKey else null
    }

    private fun xorDecode(sample: ByteArray, key: Int, length: Int): ByteArray {
        val out = ByteArray(length)
        for (i in 0 until length) {
            out[i] = ((sample[i].toInt() xor key) and 0xFF).toByte()
        }
        return out
    }

    private fun printableRatio(data: ByteArray): Double {
        if (data.isEmpty()) return 0.0
        var printable = 0
        val limit = minOf(data.size, SAMPLE_LIMIT)
        for (i in 0 until limit) {
            val v = data[i].toInt() and 0xFF
            if (v == 9 || v == 10 || v == 13 || v in 0x20..0x7E) printable++
        }
        return printable.toDouble() / limit
    }

    private fun shannon(data: ByteArray): Double {
        if (data.isEmpty()) return 0.0
        val counts = IntArray(256)
        val limit = minOf(data.size, SAMPLE_LIMIT)
        for (i in 0 until limit) counts[data[i].toInt() and 0xFF]++
        var entropy = 0.0
        for (count in counts) {
            if (count == 0) continue
            val p = count.toDouble() / limit
            entropy -= p * (ln(p) / ln(2.0))
        }
        return entropy
    }

    private fun preview(data: ByteArray): String {
        val limit = minOf(data.size, PREVIEW_LIMIT)
        val sb = StringBuilder(limit)
        for (i in 0 until limit) {
            val v = data[i].toInt() and 0xFF
            if (v == 9 || v == 10 || v == 13 || v in 0x20..0x7E) {
                sb.append(v.toChar())
            } else {
                sb.append('.')
            }
        }
        return sb.toString().replace(Regex("\\s+"), " ").trim()
    }
}
