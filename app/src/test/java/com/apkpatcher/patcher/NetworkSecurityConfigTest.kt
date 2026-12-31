package com.apkpatcher.patcher

import com.apkpatcher.analyzer.ApkAnalyzer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class NetworkSecurityConfigTest {

    @Test
    fun plaintextPinSetRemovedAndUserCertsInjected() {
        val input = """
            <network-security-config>
              <domain-config cleartextTrafficPermitted="false">
                <domain includeSubdomains="true">example.com</domain>
                <trust-anchors><certificates src="system" /></trust-anchors>
                <pin-set><pin digest="SHA-256">AAAA=</pin></pin-set>
              </domain-config>
            </network-security-config>
        """.trimIndent()

        val rewritten = NetworkSecurityConfig.rewrite(input.toByteArray(Charsets.UTF_8))
        assertNotNull(rewritten)
        val text = String(rewritten!!, Charsets.UTF_8)
        assertFalse(text.contains("pin-set"))
        assertTrue(text.contains("<certificates src=\"user\" />"))
        assertTrue(text.contains("src=\"system\""))
        assertTrue(text.contains("example.com")) // untouched parts preserved

        val after = NetworkSecurityConfig.inspect(rewritten)
        assertFalse(after.needsBypass)
        assertNull(NetworkSecurityConfig.rewrite(rewritten)) // idempotent
    }

    @Test
    fun plaintextWithoutTrustAnchorsGetsBaseConfig() {
        val input = """
            <network-security-config>
              <domain-config>
                <domain>example.com</domain>
                <pin-set><pin digest="SHA-256">AAAA=</pin></pin-set>
              </domain-config>
            </network-security-config>
        """.trimIndent()

        val rewritten = NetworkSecurityConfig.rewrite(input.toByteArray(Charsets.UTF_8))
        assertNotNull(rewritten)
        val text = String(rewritten!!, Charsets.UTF_8)
        assertFalse(text.contains("pin-set"))
        assertTrue(text.contains("<base-config><trust-anchors><certificates src=\"user\" /></trust-anchors></base-config>"))
    }

    @Test
    fun alreadyPermissivePlaintextIsUnchanged() {
        val input = """
            <network-security-config>
              <base-config>
                <trust-anchors><certificates src="user" /></trust-anchors>
              </base-config>
            </network-security-config>
        """.trimIndent()
        val inspection = NetworkSecurityConfig.inspect(input.toByteArray(Charsets.UTF_8))
        assertFalse(inspection.needsBypass)
        assertNull(NetworkSecurityConfig.rewrite(input.toByteArray(Charsets.UTF_8)))
    }

    @Test
    fun binaryConfigIsReplacedWithUserTrustAndNoPins() {
        val input = syntheticBinaryConfig(pinned = true)
        val inspection = NetworkSecurityConfig.inspect(input)
        assertTrue(inspection.binary)
        assertTrue(inspection.parsed)
        assertTrue(inspection.hasPinSet)
        assertTrue(inspection.needsBypass)

        val rewritten = NetworkSecurityConfig.rewrite(input)
        assertNotNull(rewritten)
        val out = rewritten!!
        assertEquals(3, out[0].toInt() and 0xFF) // binary XML file type
        val pool = ApkAnalyzer.parseStringPool(out)
        assertTrue("certificates in pool: $pool", "certificates" in pool)
        assertTrue("user in pool: $pool", "user" in pool)
        assertTrue("system in pool: $pool", "system" in pool)
        assertFalse("pin-set must be gone: $pool", "pin-set" in pool)

        val after = NetworkSecurityConfig.inspect(out)
        assertFalse(after.needsBypass)
        assertNull(NetworkSecurityConfig.rewrite(out)) // idempotent
    }

    @Test
    fun unparseableBinaryIsLeftAlone() {
        val garbage = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
        val inspection = NetworkSecurityConfig.inspect(garbage)
        assertFalse(inspection.needsBypass)
        assertNull(NetworkSecurityConfig.rewrite(garbage))
    }

    // -- minimal binary AXML fixture (UTF-8 pool, one element chain) -------

    private fun putU16(d: ByteArray, o: Int, v: Int) {
        d[o] = (v and 0xFF).toByte(); d[o + 1] = ((v ushr 8) and 0xFF).toByte()
    }

    private fun putU32(d: ByteArray, o: Int, v: Int) {
        putU16(d, o, v); putU16(d, o + 2, v ushr 16)
    }

    private fun syntheticBinaryConfig(pinned: Boolean): ByteArray {
        val strings = ArrayList<String>()
        fun idx(s: String): Int {
            val existing = strings.indexOf(s)
            if (existing >= 0) return existing
            strings.add(s)
            return strings.size - 1
        }
        val root = idx("network-security-config")
        val domainConfig = idx("domain-config")
        val trustAnchors = idx("trust-anchors")
        val certificates = idx("certificates")
        val src = idx("src")
        val system = idx("system")
        val pinSet = idx("pin-set")

        val poolData = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for ((i, s) in strings.withIndex()) {
            offsets[i] = poolData.size()
            val data = s.toByteArray(Charsets.UTF_8)
            check(data.size < 0x80 && s.length < 0x80)
            poolData.write(s.length)
            poolData.write(data.size)
            poolData.write(data)
            poolData.write(0)
            while (poolData.size() % 4 != 0) poolData.write(0)
        }
        val stringsStart = 28 + strings.size * 4
        val poolSize = stringsStart + poolData.size()
        val pool = ByteArray(poolSize)
        putU16(pool, 0, 0x0001); putU16(pool, 2, 28); putU32(pool, 4, poolSize)
        putU32(pool, 8, strings.size); putU32(pool, 12, 0); putU32(pool, 16, 0x100)
        putU32(pool, 20, stringsStart); putU32(pool, 24, 0)
        for (i in strings.indices) putU32(pool, 28 + i * 4, offsets[i])
        poolData.toByteArray().copyInto(pool, stringsStart)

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
        fun srcAttr(value: Int) = intArrayOf(-1, src, value, 3, value)

        val chunks = ArrayList<ByteArray>()
        chunks.add(pool)
        chunks.add(startElement(root, emptyList()))
        chunks.add(startElement(domainConfig, emptyList()))
        chunks.add(startElement(trustAnchors, emptyList()))
        chunks.add(startElement(certificates, listOf(srcAttr(system))))
        chunks.add(endElement(certificates))
        chunks.add(endElement(trustAnchors))
        if (pinned) {
            chunks.add(startElement(pinSet, emptyList()))
            chunks.add(endElement(pinSet))
        }
        chunks.add(endElement(domainConfig))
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
}
