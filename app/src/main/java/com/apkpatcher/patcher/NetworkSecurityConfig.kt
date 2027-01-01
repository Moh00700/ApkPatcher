package com.apkpatcher.patcher

import com.apkpatcher.analyzer.ApkAnalyzer
import java.io.ByteArrayOutputStream

/**
 * TLS-bypass rewriting for `res/xml/network_security_config.xml`.
 *
 * The rewrite removes every `<pin-set>` (certificate pinning) and makes the
 * config trust user-installed CAs (`<certificates src="user" />`), which is
 * what local MITM proxies need. Plaintext XML (rare in built APKs, common in
 * assets or uncompiled resources) is edited in place; compiled binary AXML
 * is replaced with a minimal equivalent config trusting user + system CAs
 * for all domains, built with the same chunk layout aapt emits.
 *
 * Anything unparseable is left untouched ([rewrite] returns null) rather
 * than risking a malformed resource that would crash the app at launch.
 */
object NetworkSecurityConfig {

    const val PATCH_ENGINE = "nsc"
    const val ENTRY_NAME = "res/xml/network_security_config.xml"

    data class Inspection(
        val binary: Boolean,
        val parsed: Boolean,
        val hasPinSet: Boolean,
        val trustsUser: Boolean,
        val needsBypass: Boolean,
        val detail: String
    )

    private val USER_CERT = Regex("certificates\\s+src\\s*=\\s*[\"']user[\"']")
    private val PIN_SET_BLOCK = Regex("<pin-set\\b[^>]*>.*?</pin-set\\s*>", RegexOption.DOT_MATCHES_ALL)
    private val PIN_SET_SELF = Regex("<pin-set\\b[^>]*/>")
    private val TRUST_ANCHORS_OPEN = Regex("<trust-anchors\\b[^>]*>", RegexOption.IGNORE_CASE)

    fun inspect(bytes: ByteArray): Inspection {
        if (bytes.isEmpty()) {
            return Inspection(false, false, false, false, false, "network security config is empty")
        }
        val trimmedStart = bytes.dropWhile { it == ' '.code.toByte() || it == '\n'.code.toByte() || it == '\r'.code.toByte() || it == '\t'.code.toByte() }
        val isText = trimmedStart.firstOrNull() == '<'.code.toByte()
        return if (isText) {
            inspectText(String(bytes, Charsets.UTF_8))
        } else {
            inspectBinary(bytes)
        }
    }

    private fun inspectText(text: String): Inspection {
        val hasPin = PIN_SET_BLOCK.containsMatchIn(text) || PIN_SET_SELF.containsMatchIn(text)
        val trustsUser = USER_CERT.containsMatchIn(text)
        val needs = hasPin || !trustsUser
        return Inspection(
            binary = false,
            parsed = true,
            hasPinSet = hasPin,
            trustsUser = trustsUser,
            needsBypass = needs,
            detail = if (needs) {
                "remove <pin-set> and trust user certificates in network_security_config.xml"
            } else {
                "network security config already trusts user CAs and has no pin-set"
            }
        )
    }

    private fun inspectBinary(bytes: ByteArray): Inspection {
        val pool = try {
            ApkAnalyzer.parseStringPool(bytes)
        } catch (_: Throwable) {
            emptyList()
        }
        if (pool.isEmpty()) {
            return Inspection(
                binary = true,
                parsed = false,
                hasPinSet = false,
                trustsUser = false,
                needsBypass = false,
                detail = "binary network security config could not be parsed; left unchanged"
            )
        }
        val hasPin = "pin-set" in pool
        val trustsUser = "user" in pool && "certificates" in pool
        val needs = hasPin || !trustsUser
        return Inspection(
            binary = true,
            parsed = true,
            hasPinSet = hasPin,
            trustsUser = trustsUser,
            needsBypass = needs,
            detail = if (needs) {
                "replace binary network security config: drop <pin-set>, trust user + system CAs"
            } else {
                "binary network security config already trusts user CAs and has no pin-set"
            }
        )
    }

    /**
     * Returns rewritten config bytes, or null when no change is needed or
     * the input cannot be handled safely.
     */
    fun rewrite(bytes: ByteArray): ByteArray? {
        val inspection = inspect(bytes)
        if (!inspection.needsBypass || !inspection.parsed) return null
        return if (inspection.binary) {
            buildBinary()
        } else {
            rewritePlaintext(String(bytes, Charsets.UTF_8))?.toByteArray(Charsets.UTF_8)
        }
    }

    private fun rewritePlaintext(text: String): String? {
        var out = PIN_SET_BLOCK.replace(text, "")
        out = PIN_SET_SELF.replace(out, "")
        if (!USER_CERT.containsMatchIn(out)) {
            val anchors = TRUST_ANCHORS_OPEN.find(out)
            val insert = "<certificates src=\"user\" />"
            out = when {
                anchors != null -> out.substring(0, anchors.range.last + 1) + insert +
                    out.substring(anchors.range.last + 1)
                out.contains("</network-security-config>") -> {
                    val at = out.indexOf("</network-security-config>")
                    out.substring(0, at) +
                        "<base-config><trust-anchors>$insert</trust-anchors></base-config>" +
                        out.substring(at)
                }
                else -> return null
            }
        }
        return if (out != text) out else null
    }

    // ---------------------------------------------------------------------
    // Minimal binary AXML builder (same layout as the test fixtures for
    // ManifestRenamer): UTF-8 string pool + start/end element chunks.
    //
    //   <network-security-config>
    //     <base-config cleartextTrafficPermitted="true">
    //       <trust-anchors>
    //         <certificates src="user"/>
    //         <certificates src="system"/>
    //       </trust-anchors>
    //     </base-config>
    //   </network-security-config>
    // ---------------------------------------------------------------------

    private fun buildBinary(): ByteArray {
        val strings = ArrayList<String>()
        fun idx(s: String): Int {
            val existing = strings.indexOf(s)
            if (existing >= 0) return existing
            strings.add(s)
            return strings.size - 1
        }
        val root = idx("network-security-config")
        val baseConfig = idx("base-config")
        val cleartext = idx("cleartextTrafficPermitted")
        val trueValue = idx("true")
        val trustAnchors = idx("trust-anchors")
        val certificates = idx("certificates")
        val src = idx("src")
        val user = idx("user")
        val system = idx("system")

        val pool = stringPool(strings)

        fun attr(valueIndex: Int) = intArrayOf(-1, src, valueIndex, 3, valueIndex)
        fun startElement(nameIndex: Int, attrs: List<IntArray>): ByteArray {
            val b = ByteArray(36 + 20 * attrs.size)
            putU16(b, 0, 0x0102); putU16(b, 2, 16); putU32(b, 4, b.size)
            putU32(b, 8, 0); putU32(b, 12, -1); putU32(b, 16, -1); putU32(b, 20, nameIndex)
            putU16(b, 24, 20); putU16(b, 26, 20); putU16(b, 28, attrs.size)
            attrs.forEachIndexed { i, a ->
                val p = 36 + i * 20
                putU32(b, p, a[0]); putU32(b, p + 4, a[1]); putU32(b, p + 8, a[2])
                putU16(b, p + 12, 8); b[p + 15] = 3
                putU32(b, p + 16, a[4])
            }
            return b
        }
        fun endElement(nameIndex: Int): ByteArray {
            val b = ByteArray(24)
            putU16(b, 0, 0x0103); putU16(b, 2, 16); putU32(b, 4, 24)
            putU32(b, 8, 0); putU32(b, 12, -1); putU32(b, 16, -1); putU32(b, 20, nameIndex)
            return b
        }

        val chunks = ArrayList<ByteArray>()
        chunks.add(pool)
        chunks.add(startElement(root, emptyList()))
        chunks.add(
            startElement(
                baseConfig,
                listOf(intArrayOf(-1, cleartext, trueValue, 3, trueValue))
            )
        )
        chunks.add(startElement(trustAnchors, emptyList()))
        chunks.add(startElement(certificates, listOf(attr(user))))
        chunks.add(endElement(certificates))
        chunks.add(startElement(certificates, listOf(attr(system))))
        chunks.add(endElement(certificates))
        chunks.add(endElement(trustAnchors))
        chunks.add(endElement(baseConfig))
        chunks.add(endElement(root))

        val total = 8 + chunks.sumOf { it.size }
        val out = ByteArray(total)
        putU16(out, 0, 0x0003); putU16(out, 2, 8); putU32(out, 4, total)
        var pos = 8
        for (chunk in chunks) {
            chunk.copyInto(out, pos)
            pos += chunk.size
        }
        return out
    }

    private fun stringPool(strings: List<String>): ByteArray {
        val data = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for ((i, s) in strings.withIndex()) {
            offsets[i] = data.size()
            val utf8 = s.toByteArray(Charsets.UTF_8)
            require(utf8.size < 0x80 && s.length < 0x80) { "pool string too long: $s" }
            data.write(s.length)
            data.write(utf8.size)
            data.write(utf8)
            data.write(0)
            while (data.size() % 4 != 0) data.write(0)
        }
        val stringsStart = 28 + strings.size * 4
        val poolSize = stringsStart + data.size()
        val pool = ByteArray(poolSize)
        putU16(pool, 0, 0x0001); putU16(pool, 2, 28); putU32(pool, 4, poolSize)
        putU32(pool, 8, strings.size); putU32(pool, 12, 0); putU32(pool, 16, 0x100)
        putU32(pool, 20, stringsStart); putU32(pool, 24, 0)
        for (i in strings.indices) putU32(pool, 28 + i * 4, offsets[i])
        data.toByteArray().copyInto(pool, stringsStart)
        return pool
    }

    private fun putU16(d: ByteArray, o: Int, v: Int) {
        d[o] = (v and 0xFF).toByte()
        d[o + 1] = ((v ushr 8) and 0xFF).toByte()
    }

    private fun putU32(d: ByteArray, o: Int, v: Int) {
        putU16(d, o, v)
        putU16(d, o + 2, v ushr 16)
    }
}
