package com.apkpatcher.analyzer

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Pure-JVM regression tests for [HermesBytecode]. Fixtures are synthetic HBC
 * files built byte-for-byte the way the parser expects them, so they run
 * without a device or SDK.
 */
class HermesBytecodeTest {

    private fun u32le(value: Int): ByteArray = byteArrayOf(
        (value and 0xFF).toByte(),
        ((value ushr 8) and 0xFF).toByte(),
        ((value ushr 16) and 0xFF).toByte(),
        ((value ushr 24) and 0xFF).toByte()
    )

    private fun setU32(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = (value and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 2] = ((value ushr 16) and 0xFF).toByte()
        buf[offset + 3] = ((value ushr 24) and 0xFF).toByte()
    }

    private fun setU64(buf: ByteArray, offset: Int, value: Long) {
        for (i in 0 until 8) {
            buf[offset + i] = ((value ushr (8 * i)) and 0xFF).toByte()
        }
    }

    private fun bcWithStringId(stringId: Int, times: Int = 1): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0xAB.toByte(), 0xAB.toByte(), 0xAB.toByte()))
        repeat(times) {
            out.write(u32le(stringId))
            out.write(byteArrayOf(0xCD.toByte(), 0xCD.toByte()))
        }
        return out.toByteArray()
    }

    private fun buildHbc(
        version: Int,
        funcHeaderSize: Int,
        strings: List<Pair<Boolean, ByteArray>>,
        kinds: List<Pair<Boolean, Int>>,
        identifierCount: Int,
        funcBytecode: List<ByteArray>
    ): ByteArray {
        val storage = ByteArrayOutputStream()
        val small = ArrayList<Int>()
        val overflow = ArrayList<Pair<Int, Int>>()
        for ((isUtf16, data) in strings) {
            val offset = storage.size()
            storage.write(data)
            val length = if (isUtf16) data.size / 2 else data.size
            if (offset >= (1 shl 23) || length >= 0xFF) {
                val index = overflow.size
                overflow.add(offset to length)
                small.add((if (isUtf16) 1 else 0) or (index shl 1) or (0xFF shl 24))
            } else {
                small.add((if (isUtf16) 1 else 0) or (offset shl 1) or (length shl 24))
            }
        }

        val funcCount = funcBytecode.size
        val kindsOff = 128 + funcCount * funcHeaderSize
        val hashesOff = kindsOff + kinds.size * 4
        val smallOff = hashesOff + identifierCount * 4
        val overflowOff = smallOff + strings.size * 4
        val storageOff = overflowOff + overflow.size * 8
        val bytecodeBase = storageOff + storage.size()
        val totalLen = bytecodeBase + funcBytecode.sumOf { it.size } + 20

        val header = ByteArray(128)
        setU64(header, 0, HermesBytecode.MAGIC)
        setU32(header, 8, version)
        setU32(header, 32, totalLen)
        setU32(header, 36, 0)
        setU32(header, 40, funcCount)
        setU32(header, 44, kinds.size)
        setU32(header, 48, identifierCount)
        setU32(header, 52, strings.size)
        setU32(header, 56, overflow.size)
        setU32(header, 60, storage.size())

        val out = ByteArrayOutputStream()
        out.write(header)
        var offset = bytecodeBase
        for ((i, blob) in funcBytecode.withIndex()) {
            val word1 = (offset and 0x1FFFFFF) or (0 shl 25)
            val word2 = (blob.size and 0x7FFF) or ((i and 0x1FFFF) shl 15)
            out.write(u32le(word1))
            out.write(u32le(word2))
            out.write(u32le(0))
            if (funcHeaderSize == 16) out.write(ByteArray(4))
            offset += blob.size
        }
        for ((isIdentifier, count) in kinds) {
            val datum = (if (isIdentifier) Int.MIN_VALUE else 0) or count
            out.write(u32le(datum))
        }
        out.write(ByteArray(identifierCount * 4))
        for (value in small) out.write(u32le(value))
        for ((off, length) in overflow) {
            out.write(u32le(off))
            out.write(u32le(length))
        }
        out.write(storage.toByteArray())
        for (blob in funcBytecode) out.write(blob)
        out.write(ByteArray(20))
        val bytes = out.toByteArray()
        assertEquals(totalLen, bytes.size)
        return bytes
    }

    private fun utf8(text: String): ByteArray = text.toByteArray(Charsets.UTF_8)

    private fun v94Fixture(): ByteArray {
        val strings = listOf(
            false to utf8("isPremium"),
            false to utf8("purchase"),
            true to "café".toByteArray(Charsets.UTF_16LE),
            false to utf8("isVip"),
            false to ByteArray(300) { 'x'.code.toByte() },
            false to utf8("restorePurchases")
        )
        val kinds = listOf(false to 5, true to 1)
        val funcs = listOf(
            bcWithStringId(0, times = 2),
            ByteArray(16) { 0xEE.toByte() },
            bcWithStringId(3) + bcWithStringId(0)
        )
        return buildHbc(94, 16, strings, kinds, 1, funcs)
    }

    private fun v99Fixture(): ByteArray {
        val strings = listOf(
            false to utf8("hello"),
            false to utf8("isPremium"),
            true to "vip_member".toByteArray(Charsets.UTF_16LE),
            false to utf8("hasSubscription")
        )
        val kinds = listOf(false to 3, true to 1)
        val funcs = listOf(
            bcWithStringId(1, times = 2),
            ByteArray(16) { 0xEE.toByte() }
        )
        return buildHbc(99, 12, strings, kinds, 1, funcs)
    }

    @Test
    fun parsesV94StringsKindsAndOverflow() {
        val bundle = HermesBytecode.parse(v94Fixture())
        assertNotNull(bundle)
        val b = bundle!!
        assertEquals(94, b.header.version)
        assertEquals("C", b.header.layoutClass)
        assertEquals(16, b.header.functionHeaderSize)
        assertEquals(6, b.header.stringCount)
        assertEquals(1, b.header.overflowStringCount)

        val byId = b.strings.associateBy { it.id }
        assertEquals("isPremium", byId[0]?.value)
        assertEquals("café", byId[2]?.value)
        assertTrue(byId[2]?.isUtf16 == true)
        assertEquals(300, byId[4]?.value?.length ?: -1)
        assertEquals("restorePurchases", byId[5]?.value)
        assertFalse(byId[0]?.isIdentifier ?: true)
        assertTrue(byId[5]?.isIdentifier == true)
    }

    @Test
    fun parsesV99HeaderAndIdentifierKind() {
        val bundle = HermesBytecode.parse(v99Fixture())
        assertNotNull(bundle)
        val b = bundle!!
        assertEquals(99, b.header.version)
        assertEquals("E", b.header.layoutClass)
        assertEquals(12, b.header.functionHeaderSize)

        val byId = b.strings.associateBy { it.id }
        assertEquals("isPremium", byId[1]?.value)
        assertEquals("hasSubscription", byId[3]?.value)
        assertTrue(byId[3]?.isIdentifier == true)
        assertFalse(byId[1]?.isIdentifier ?: true)
    }

    @Test
    fun decodesFunctionHeadersAndNameIds() {
        val bundle = HermesBytecode.parse(v94Fixture())
        assertNotNull(bundle)
        val functions = bundle!!.functions
        assertEquals(3, functions.size)
        assertEquals(0, functions[0].index)
        assertEquals(0, functions[0].nameStringId)
        assertEquals(2, functions[2].nameStringId)
        assertTrue(functions.all { it.bytecodeSize > 0 })
        assertTrue(functions[0].bytecodeOffset < functions[1].bytecodeOffset)
        assertTrue(functions[1].bytecodeOffset < functions[2].bytecodeOffset)
    }

    @Test
    fun overflowed12ByteHeaderIsSkipped() {
        // HBC v99 small headers are 12 bytes; the flags byte (bit 5 =
        // overflowed) is the last byte at header+11. An overflowed header
        // stores a large-header offset in place of bytecode offset/size,
        // so it must be skipped even when those words look like a valid
        // bytecode range.
        val funcs = listOf(
            byteArrayOf(150.toByte(), 0, 118, 0),
            byteArrayOf(16, 0, 1, 118, 0),
            byteArrayOf(118, 0)
        )
        val bytes = buildHbc(
            99, 12,
            listOf(false to utf8("hello")),
            listOf(false to 1),
            1,
            funcs
        )
        val mutated = bytes.copyOf()
        val flagPos = 128 + 12 + 11
        mutated[flagPos] = (mutated[flagPos].toInt() or 0x20).toByte()
        val bundle = HermesBytecode.parse(mutated)
        assertNotNull(bundle)
        assertEquals(listOf(0, 2), bundle!!.functions.map { it.index })
    }

    @Test
    fun overflowed16ByteHeaderIsSkipped() {
        // HBC <= 96 small headers are 16 bytes; the flags byte is at
        // header+15, again with overflowed at bit 5.
        val funcs = listOf(
            byteArrayOf(150.toByte(), 0, 118, 0),
            byteArrayOf(16, 0, 1, 118, 0),
            byteArrayOf(118, 0)
        )
        val bytes = buildHbc(
            94, 16,
            listOf(false to utf8("hello")),
            listOf(false to 1),
            1,
            funcs
        )
        val mutated = bytes.copyOf()
        val flagPos = 128 + 16 + 15
        mutated[flagPos] = (mutated[flagPos].toInt() or 0x20).toByte()
        val bundle = HermesBytecode.parse(mutated)
        assertNotNull(bundle)
        assertEquals(listOf(0, 2), bundle!!.functions.map { it.index })
    }

    @Test
    fun ranksXrefCandidatesByHitCount() {
        val bytes = v94Fixture()
        val bundle = HermesBytecode.parse(bytes)
        assertNotNull(bundle)
        val xrefs = HermesBytecode.findStringXrefs(bytes, bundle!!, setOf(0, 3))
        assertEquals(listOf(0, 2), xrefs[0])
        assertEquals(listOf(2), xrefs[3])

        val missing = HermesBytecode.findStringXrefs(bytes, bundle, setOf(9999))
        assertTrue(missing.isEmpty())
    }

    @Test
    fun xrefDetailsKeepFunctionIndexAndOffsets() {
        val bytes = v94Fixture()
        val bundle = HermesBytecode.parse(bytes)
        assertNotNull(bundle)
        val b = bundle!!
        val stringIds = setOf(0, 3)
        val details = HermesBytecode.findStringXrefDetails(bytes, b, stringIds)
        assertTrue(details.containsKey(0))
        assertTrue(details.containsKey(3))
        val id0 = details[0]!!.map { it.functionIndex }
        assertEquals(listOf(0, 2), id0)
        assertEquals(2, details[0]!![0].hitCount)
        for (entry in details[0]!!) {
            assertTrue(entry.functionOffset >= 0)
            assertTrue(entry.functionSize > 0)
            assertTrue(entry.firstHitOffset >= 0)
            assertTrue(entry.hitCount > 0)
        }
        val id3 = details[3]!!.map { it.functionIndex }
        assertEquals(listOf(2), id3)
    }

    @Test
    fun finds16BitStringXrefCandidates() {
        // HBC v99 GetById (opcode 69, size 6: Reg8, Reg8, UInt8, UInt16 id)
        // followed by Ret (118, size 2). The u16 string id operand at file
        // offset+4 is found by the 16-bit scan and passes walker validation
        // (it lands inside the GetById instruction, past its opcode byte).
        val code = byteArrayOf(69, 2, 0, 0, 1, 0, 118, 2)
        val bytes = buildHbc(
            99, 12,
            listOf(false to utf8("hello"), false to utf8("isPremium")),
            listOf(false to 2),
            1,
            listOf(code)
        )
        val bundle = HermesBytecode.parse(bytes)
        assertNotNull(bundle)
        val refs = HermesBytecode.findStringXrefs16(bytes, bundle!!, setOf(1))
        assertEquals(listOf(0), refs[1])
        // The 32-bit scan does not see the u16 operand as a u32 string id.
        assertTrue(HermesBytecode.findStringXrefs(bytes, bundle, setOf(1)).isEmpty())
    }

    @Test
    fun xrefScanFiltersBoundaryCoincidentalHitsWhenWalkerSucceeds() {
        // Mov (16, size 3); LoadConstFalse (150, size 2); Ret (118, size 2).
        // The u16 value 150 occurs only at the LoadConstFalse opcode offset
        // (an instruction boundary), so walker validation filters it out.
        val code = byteArrayOf(16, 0, 1, 150.toByte(), 0, 118, 0)
        val bytes = buildHbc(
            99, 12,
            listOf(false to utf8("hello")),
            listOf(false to 1),
            1,
            listOf(code)
        )
        val bundle = HermesBytecode.parse(bytes)
        assertNotNull(bundle)
        val refs = HermesBytecode.findStringXrefs16(bytes, bundle!!, setOf(150))
        assertTrue(refs.isEmpty())
        // The walker itself still finds the LoadConstFalse site.
        assertEquals(
            listOf(bundle.functions[0].bytecodeOffset + 3),
            HermesBytecode.findLoadConstFalseSites(bytes, bundle, 0)
        )
    }

    @Test
    fun walkerFindsSingleLoadConstFalseAndPatchFlipsIt() {
        // HBC v99 opcodes: Mov=16 (size 3), LoadConstTrue=149, LoadConstFalse=150, Ret=118 (size 2).
        val code = byteArrayOf(16, 0, 1, 150.toByte(), 0, 118, 0)
        val bytes = buildHbc(
            99, 12,
            listOf(false to utf8("hello")),
            listOf(false to 1),
            1,
            listOf(code)
        )
        val bundle = HermesBytecode.parse(bytes)
        assertNotNull(bundle)
        val fn = bundle!!.functions.single()
        val sites = HermesBytecode.findLoadConstFalseSites(bytes, bundle, fn.index)
        assertEquals(listOf(fn.bytecodeOffset + 3), sites)

        val outcome = HermesBytecode.patchSingleLoadConstFalse(bytes, bundle, fn.index)
        val patched = outcome.bytes
        assertNotNull(patched)
        val out = patched!!
        assertEquals(bytes.size, out.size)
        assertEquals(149, out[fn.bytecodeOffset + 3].toInt() and 0xFF)
        assertEquals(16, out[fn.bytecodeOffset].toInt() and 0xFF)
        assertEquals(99, HermesBytecode.parse(out)!!.header.version)

        // After flipping, the walker finds no LoadConstFalse left to patch.
        val reparsed = HermesBytecode.parse(out)!!
        assertTrue(HermesBytecode.findLoadConstFalseSites(out, reparsed, fn.index).isEmpty())
        assertNull(HermesBytecode.patchSingleLoadConstFalse(out, reparsed, fn.index).bytes)
    }

    @Test
    fun walkerRejectsMultipleSitesAndUnknownOpcodes() {
        val strings = listOf(false to utf8("hello"))
        val kinds = listOf(false to 1)

        val twoFalse = buildHbc(
            99, 12, strings, kinds, 1,
            listOf(byteArrayOf(150.toByte(), 0, 150.toByte(), 0, 118, 0))
        )
        val twoBundle = HermesBytecode.parse(twoFalse)!!
        assertEquals(
            2,
            HermesBytecode.findLoadConstFalseSites(twoFalse, twoBundle, 0).size
        )
        assertNull(HermesBytecode.patchSingleLoadConstFalse(twoFalse, twoBundle, 0).bytes)

        val unknown = buildHbc(
            99, 12, strings, kinds, 1,
            listOf(byteArrayOf(0xFF.toByte(), 0, 118, 0))
        )
        val unknownBundle = HermesBytecode.parse(unknown)!!
        assertTrue(HermesBytecode.findLoadConstFalseSites(unknown, unknownBundle, 0).isEmpty())
        assertNull(HermesBytecode.patchSingleLoadConstFalse(unknown, unknownBundle, 0).bytes)
    }

    @Test
    fun detectsDeltaMagicButDoesNotParseIt() {
        val bytes = v94Fixture().copyOf()
        setU64(bytes, 0, HermesBytecode.DELTA_MAGIC)
        assertTrue(HermesBytecode.looksLike(bytes))
        val header = HermesBytecode.parseHeader(bytes)
        assertNotNull(header)
        assertTrue(header!!.delta)
        assertNull(HermesBytecode.parse(bytes))
    }

    @Test
    fun truncatedBundleIsFlaggedNotFatal() {
        val bytes = v94Fixture()
        val cut = bytes.copyOf(bytes.size * 7 / 10)
        val bundle = HermesBytecode.parse(cut)
        assertNotNull(bundle)
        assertTrue(bundle!!.truncated)
    }

    @Test
    fun multiSiteGetterBodyIsReplacedWithTrueRet() {
        // v99: LCF=150, LCT=149, Mov=16, Ret=118.
        // Getter: LCF r0; Mov r0,r1; LCF r1; Ret r0 — two false sites.
        val code = byteArrayOf(150.toByte(), 0, 16, 0, 1, 150.toByte(), 1, 118, 0)
        val bytes = buildHbc(
            99, 12,
            listOf(false to utf8("hello")),
            listOf(false to 1),
            1,
            listOf(code)
        )
        val bundle = HermesBytecode.parse(bytes)!!
        val plan = HermesBytecode.gatePatchPlan(bytes, bundle, 0)
        assertNotNull(plan)
        assertEquals(HermesBytecode.GatePatchMode.BODY_REPLACE, plan!!.mode)
        assertEquals(2, plan.sites.size)

        val outcome = HermesBytecode.patchHermesGateFunction(bytes, bundle, 0)
        assertNotNull(outcome.bytes)
        val patched = outcome.bytes!!
        val reparsed = HermesBytecode.parse(patched)!!
        assertTrue(HermesBytecode.findLoadConstFalseSites(patched, reparsed, 0).isEmpty())
        val fn = reparsed.functions.single()
        assertEquals(149, patched[fn.bytecodeOffset].toInt() and 0xFF)
        assertEquals(0, patched[fn.bytecodeOffset + 1].toInt() and 0xFF)
        assertEquals(118, patched[fn.bytecodeOffset + 2].toInt() and 0xFF)
        assertEquals(0, patched[fn.bytecodeOffset + 3].toInt() and 0xFF)
    }

    @Test
    fun xrefGetterWith16BitStringIdGetsBodyReplacePlan() {
        // v99 GetByIdShort (68): [68, dstReg, objReg, cacheIdx, stringId:UInt8]
        // then Ret r0. No LoadConstFalse anywhere — the old plan logic
        // returned null for this shape (manual-only despite the gate
        // being a trivial property getter for a premium string).
        val code = byteArrayOf(68, 0, 1, 0, 1, 118, 0)
        val bytes = buildHbc(
            99, 12,
            listOf(false to utf8("hello"), false to utf8("isPremium")),
            listOf(false to 2),
            1,
            listOf(code)
        )
        val bundle = HermesBytecode.parse(bytes)!!
        val plan = HermesBytecode.gatePatchPlan(bytes, bundle, 0)
        assertNotNull(plan)
        assertEquals(HermesBytecode.GatePatchMode.BODY_REPLACE, plan!!.mode)
        assertEquals(listOf(bundle.functions[0].bytecodeOffset), plan.sites)

        val outcome = HermesBytecode.patchHermesGateFunction(bytes, bundle, 0)
        assertNotNull(outcome.bytes)
        val patched = outcome.bytes!!
        val fnOff = bundle.functions[0].bytecodeOffset
        assertEquals(149, patched[fnOff].toInt() and 0xFF) // LoadConstTrue (v99)
        assertEquals(118, patched[fnOff + 2].toInt() and 0xFF) // Ret
    }

    @Test
    fun loadConstStringGetterGetsBodyReplacePlan() {
        // v99 LoadConstString (144): [144, reg, idLo, idHi] then Ret.
        val code = byteArrayOf(144.toByte(), 0, 1, 0, 118, 0)
        val bytes = buildHbc(
            99, 12,
            listOf(false to utf8("hello"), false to utf8("isPremium")),
            listOf(false to 2),
            1,
            listOf(code)
        )
        val bundle = HermesBytecode.parse(bytes)!!
        val plan = HermesBytecode.gatePatchPlan(bytes, bundle, 0)
        assertNotNull(plan)
        assertEquals(HermesBytecode.GatePatchMode.BODY_REPLACE, plan!!.mode)
    }

    @Test
    fun nonPremiumXrefGetterHasNoPlan() {
        // Same GetByIdShort shape but the string is not premium-named.
        val code = byteArrayOf(68, 0, 1, 0, 0, 118, 0)
        val bytes = buildHbc(
            99, 12,
            listOf(false to utf8("hello"), false to utf8("isPremium")),
            listOf(false to 2),
            1,
            listOf(code)
        )
        val bundle = HermesBytecode.parse(bytes)!!
        assertNull(HermesBytecode.gatePatchPlan(bytes, bundle, 0))
    }

    @Test
    fun constFalseGuardedJumpGetsJumpFlipPlan() {
        // v99: LoadConstFalse r0; JmpFalse r0 -> locked; LoadConstTrue r0; Ret;
        // locked: LoadConstFalse r0; Ret. Flipping JmpFalse->JmpTrue makes
        // the (constant-false) jump never taken, landing on the feature path.
        val code = byteArrayOf(
            150.toByte(), 0, // LoadConstFalse r0
            179.toByte(), 7, 0, // JmpFalse r0, +7 -> locked block
            149.toByte(), 0, // LoadConstTrue r0 (feature)
            118, 0, // Ret r0
            150.toByte(), 0, // locked: LoadConstFalse r0
            118, 0 // Ret r0
        )
        val bytes = buildHbc(
            99, 12,
            listOf(false to utf8("hello")),
            listOf(false to 1),
            1,
            listOf(code)
        )
        val bundle = HermesBytecode.parse(bytes)!!
        val fnOff = bundle.functions[0].bytecodeOffset
        val plan = HermesBytecode.gatePatchPlan(bytes, bundle, 0)
        assertNotNull(plan)
        assertEquals(HermesBytecode.GatePatchMode.JUMP_FLIP, plan!!.mode)
        assertEquals(listOf(fnOff + 2), plan.sites)

        val outcome = HermesBytecode.patchHermesGateFunction(bytes, bundle, 0)
        assertNotNull(outcome.bytes)
        val patched = outcome.bytes!!
        assertEquals(177, patched[fnOff + 2].toInt() and 0xFF) // JmpTrue (v99)
        assertEquals(150.toByte(), patched[fnOff]) // const load untouched
        assertNotNull(HermesBytecode.parse(patched))
    }

    @Test
    fun multiSiteNonGetterIsRefused() {
        // v99 LoadConstString=144 (size 4) makes this a non-getter shape
        // with two LoadConstFalse sites: no safe automatic plan.
        val code = byteArrayOf(144.toByte(), 0, 1, 0, 150.toByte(), 0, 150.toByte(), 1, 118, 0)
        val bytes = buildHbc(
            99, 12,
            listOf(false to utf8("hello")),
            listOf(false to 1),
            1,
            listOf(code)
        )
        val bundle = HermesBytecode.parse(bytes)!!
        assertEquals(null, HermesBytecode.gatePatchPlan(bytes, bundle, 0))
        assertNull(HermesBytecode.patchHermesGateFunction(bytes, bundle, 0).bytes)
    }

    @Test
    fun singleSiteNonGetterStillFlips() {
        val code = byteArrayOf(144.toByte(), 0, 1, 0, 150.toByte(), 2, 118, 0)
        val bytes = buildHbc(
            99, 12,
            listOf(false to utf8("hello")),
            listOf(false to 1),
            1,
            listOf(code)
        )
        val bundle = HermesBytecode.parse(bytes)!!
        val plan = HermesBytecode.gatePatchPlan(bytes, bundle, 0)
        assertNotNull(plan)
        assertEquals(HermesBytecode.GatePatchMode.SINGLE, plan!!.mode)
        val outcome = HermesBytecode.patchHermesGateFunction(bytes, bundle, 0)
        assertNotNull(outcome.bytes)
        val reparsed = HermesBytecode.parse(outcome.bytes!!)!!
        assertTrue(
            HermesBytecode.findLoadConstFalseSites(outcome.bytes!!, reparsed, 0).isEmpty()
        )
    }

    @Test
    fun opcodeTablesMatchUpstreamLengthsAndLoadConstOpcodes() {
        // Lengths are the opcode counts in hermes-dec (BytecodeList.def) /
        // r2hermes for HBC 93-94. A regenerated table that shifts entries
        // (e.g. by indexing the instruction list instead of the opcode
        // number) or truncates the tail fails here instead of silently
        // mis-walking real bundles.
        val expectedLengths = mapOf(
            83 to 185, 84 to 199, 85 to 201, 86 to 201, 87 to 204,
            89 to 204, 90 to 204, 92 to 206, 93 to 204, 94 to 206,
            95 to 206, 96 to 206, 97 to 197, 98 to 219, 99 to 220
        )
        assertEquals(expectedLengths.keys, HermesOpcodeTables.SIZES.keys)
        for ((version, length) in expectedLengths) {
            val sizes = HermesOpcodeTables.SIZES.getValue(version)
            assertEquals("HBC v$version opcode count", length, sizes.size)
            assertTrue(sizes.all { it in 1..18 })
            val falseOpcode = HermesOpcodeTables.LOAD_CONST_FALSE.getValue(version)
            val trueOpcode = HermesOpcodeTables.LOAD_CONST_TRUE.getValue(version)
            // LoadConstTrue immediately precedes LoadConstFalse in every
            // published table; both are opcode + Reg8 = 2 bytes, which is
            // what makes the in-place flip same-size.
            assertEquals("HBC v$version LCT", falseOpcode - 1, trueOpcode)
            assertEquals("HBC v$version LoadConstFalse size", 2, sizes[falseOpcode])
            assertEquals("HBC v$version LoadConstTrue size", 2, sizes[trueOpcode])
            val retOpcode = HermesOpcodeTables.RET.getValue(version)
            assertEquals("HBC v$version Ret size", 2, sizes[retOpcode])
            val movOpcode = HermesOpcodeTables.MOV.getValue(version)
            assertEquals("HBC v$version Mov size", 3, sizes[movOpcode])
        }
        assertEquals(expectedLengths.keys, HermesOpcodeTables.RET.keys)
        assertEquals(expectedLengths.keys, HermesOpcodeTables.MOV.keys)
        // Spot checks that catch the classic off-by-one shift at Inc (37):
        // Inc is Reg8, Reg8 in every version that has it.
        for (version in listOf(93, 94, 95, 96)) {
            assertEquals("HBC v$version Inc size", 3, HermesOpcodeTables.SIZES.getValue(version)[37])
        }
    }

    @Test
    fun findsNearestWalkerVerifiedProximityCandidates() {
        // v99: GetByIdLong (opcode 70, size 8) reads string id 0 but has no
        // LoadConstFalse, so it is not a safe gate on its own.
        val xrefNoGate = byteArrayOf(70, 1, 0, 0, 0, 0, 0, 0, 118, 0)
        val getter = byteArrayOf(150.toByte(), 0, 118, 0)
        val singleNonGetter = byteArrayOf(
            144.toByte(), 0, 1, 0, 150.toByte(), 2, 118, 0
        )
        val filler = ByteArray(16) { 0xEE.toByte() }
        val funcs = listOf(
            xrefNoGate,      // #0 anchor, unpatchable
            getter,          // #1 distance 1, BODY_REPLACE
            filler,          // #2 walker rejects unknown opcode
            singleNonGetter, // #3 distance 3, SINGLE
            getter,          // #4 distance 4, BODY_REPLACE
            getter           // #5 distance 5, outside default window
        )
        val bytes = buildHbc(
            99, 12,
            listOf(false to utf8("hello"), false to utf8("isPremium")),
            listOf(false to 2),
            0,
            funcs
        )
        val bundle = HermesBytecode.parse(bytes)
        assertNotNull(bundle)
        val b = bundle!!

        val nearby = HermesBytecode.findNearbyGateCandidates(
            bytes, b, setOf(0), maxDistance = 4, maxResults = 4
        )
        assertEquals(listOf(1, 3, 4), nearby.map { it.functionIndex })
        assertEquals(listOf(1, 3, 4), nearby.map { it.indexDistance })
        assertTrue(nearby.all { it.anchorFunctionIndex == 0 })
        assertEquals(HermesBytecode.GatePatchMode.BODY_REPLACE, nearby[0].plan.mode)
        assertEquals(HermesBytecode.GatePatchMode.SINGLE, nearby[1].plan.mode)
        assertEquals(1, HermesBytecode.findNearbyGateCandidates(
            bytes, b, setOf(0), maxDistance = 4, maxResults = 1
        ).size)
        assertTrue(HermesBytecode.findNearbyGateCandidates(
            bytes, b, emptySet()
        ).isEmpty())
        assertTrue(HermesBytecode.findNearbyGateCandidates(
            bytes, b, setOf(999)
        ).isEmpty())
    }

    private fun scanHermesBundle(bytes: ByteArray): List<AnalysisResult> {
        val dir = Files.createTempDirectory("hermes-scan").toFile()
        val apk = File(dir, "hermes.apk")
        try {
            ZipOutputStream(apk.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("assets/index.android.bundle"))
                zip.write(bytes)
                zip.closeEntry()
            }
            return runBlocking { AssetGateScanner.scan(apk) }
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun proximityFixture(directPatchable: Boolean): ByteArray {
        val xref = if (directPatchable) {
            // GetByIdLong + LoadConstFalse r0 + Ret r0: one direct false site.
            byteArrayOf(70, 1, 0, 0, 0, 0, 0, 0, 150.toByte(), 0, 118, 0)
        } else {
            // GetByIdLong + Call + Ret r0: a real string xref in a function
            // with no false to flip and a non-pure-getter shape (Call breaks
            // the BODY_REPLACE getter shape), so only the proximity
            // fallback can patch this hit.
            byteArrayOf(70, 1, 0, 0, 0, 0, 0, 0, 106, 0, 0, 0, 118, 0)
        }
        val getter = byteArrayOf(150.toByte(), 0, 118, 0)
        return buildHbc(
            99, 12,
            listOf(false to utf8("isPremium"), false to utf8("gateHelper")),
            listOf(false to 2),
            0,
            listOf(xref, getter)
        )
    }

    @Test
    fun scannerFallsBackToProximityCallerCandidateWhenXrefIsNotPatchable() {
        val bytes = proximityFixture(directPatchable = false)
        val findings = scanHermesBundle(bytes)
        val finding = findings.firstOrNull { it.type == AnalysisResult.Type.HERMES_GATE }
        assertNotNull("Hermes proximity finding missing: $findings", finding)
        val h = finding!!
        assertTrue("proximity finding must be auto-patchable", h.patchable)
        assertEquals(HermesBytecode.PATCH_ENGINE, h.patchEngine)
        assertEquals("1", h.assetToken)
        assertTrue(h.patchHint.contains("proximity", ignoreCase = true))
        assertTrue(h.description.contains("proximity", ignoreCase = true))
        assertTrue(h.evidence.any { it.contains("nearby caller-site", ignoreCase = true) })
        assertTrue(h.evidence.any { it.contains("proximity heuristic", ignoreCase = true) })

        val bundle = HermesBytecode.parse(bytes)!!
        val outcome = HermesBytecode.patchHermesGateFunction(bytes, bundle, 1)
        assertNotNull(outcome.detail, outcome.bytes)
        val patched = outcome.bytes
        assertNotNull(patched)
        val reparsed = HermesBytecode.parse(patched!!)!!
        assertTrue(
            HermesBytecode.findLoadConstFalseSites(patched, reparsed, 1).isEmpty()
        )
        val fn = reparsed.functions.first { it.index == 1 }
        assertEquals(149, patched[fn.bytecodeOffset].toInt() and 0xFF)
    }

    @Test
    fun scannerPrefersDirectPatchableXrefOverProximityCandidate() {
        val bytes = proximityFixture(directPatchable = true)
        val findings = scanHermesBundle(bytes)
        val h = findings.firstOrNull { it.type == AnalysisResult.Type.HERMES_GATE }
        assertNotNull("Hermes direct finding missing: $findings", h)
        assertTrue(h!!.patchable)
        assertEquals("0", h.assetToken)
        assertFalse(h.description.contains("proximity", ignoreCase = true))
    }

    @Test
    fun proximityFallbackClaimsDistinctFunctionsForMultipleGateStrings() {
        // Both gate strings xref function #0, which has no LoadConstFalse.
        val idsInOne = byteArrayOf(
            70, 1, 0, 0, 0, 0, 0, 0, // GetByIdLong string #0
            70, 1, 0, 0, 1, 0, 0, 0, // GetByIdLong string #1
            106, 0, 0, 0, // Call: breaks the pure-getter shape
            118, 0
        )
        val getter = byteArrayOf(150.toByte(), 0, 118, 0)
        val bytes = buildHbc(
            99, 12,
            listOf(false to utf8("isPremium"), false to utf8("isVip")),
            listOf(false to 2),
            0,
            listOf(idsInOne, getter, getter)
        )
        val findings = scanHermesBundle(bytes)
            .filter { it.type == AnalysisResult.Type.HERMES_GATE }
        assertEquals(2, findings.size)
        assertTrue(findings.all { it.patchable })
        assertEquals(setOf("1", "2"), findings.mapNotNull { it.assetToken }.toSet())
        assertTrue(findings.all { it.patchHint.contains("proximity", ignoreCase = true) })
    }

    @Test
    fun scannerKeepsSharedDirectPatchableFunctionForBothGateStrings() {
        // Both gate strings xref function #0, which has one LoadConstFalse.
        val shared = byteArrayOf(
            70, 1, 0, 0, 0, 0, 0, 0,
            70, 1, 0, 0, 1, 0, 0, 0,
            150.toByte(), 0,
            118, 0
        )
        val getter = byteArrayOf(150.toByte(), 0, 118, 0)
        val bytes = buildHbc(
            99, 12,
            listOf(false to utf8("isPremium"), false to utf8("isVip")),
            listOf(false to 2),
            0,
            listOf(shared, getter)
        )
        val findings = scanHermesBundle(bytes)
            .filter { it.type == AnalysisResult.Type.HERMES_GATE }
        assertEquals(2, findings.size)
        assertTrue(findings.all { it.patchable })
        assertEquals(setOf("0"), findings.mapNotNull { it.assetToken }.toSet())
        assertTrue(findings.none { it.description.contains("proximity", ignoreCase = true) })
    }

    @Test
    fun rejectsGarbage() {
        assertFalse(HermesBytecode.looksLike(ByteArray(128) { 1 }))
        assertNull(HermesBytecode.parseHeader(ByteArray(128) { 1 }))
        assertNull(HermesBytecode.parse(ByteArray(10)))
    }
}
