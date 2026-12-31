package com.apkpatcher.analyzer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure-JVM regression tests for [DotNetAssemblyPatcher] backed by the tiny
 * hand-built PE/CLI fixture at `src/test/resources/dotnet/gate-assembly.dll`.
 */
class DotNetAssemblyPatcherTest {

    private fun fixture(): ByteArray {
        val stream = checkNotNull(
            DotNetAssemblyPatcherTest::class.java.classLoader
                ?.getResourceAsStream("dotnet/gate-assembly.dll")
        ) { "Missing test fixture dotnet/gate-assembly.dll" }
        return stream.use { it.readBytes() }
    }

    @Test
    fun inspectsFixtureAndReportsOnlyBooleanPremiumGates() {
        val inspection = DotNetAssemblyPatcher.inspect(fixture())
        assertTrue(inspection.valid)
        assertEquals(4, inspection.methodCount)
        assertEquals(2, inspection.candidates.size)

        val byName = inspection.candidates.associateBy { it.name }
        val premium = byName["IsPremium"]
        assertNotNull(premium)
        assertEquals("Fixture.PremiumGate.IsPremium", premium!!.label)
        assertEquals(0x06000001, premium.token)
        assertEquals(3, premium.bodySize)
        assertNull(premium.matchedLiteral)
        assertTrue(premium.reason.contains("name"))

        val literal = byName["CanViewContent"]
        assertNotNull(literal)
        assertEquals("Fixture.AccountAccess.CanViewContent", literal!!.label)
        assertEquals(0x06000003, literal.token)
        assertEquals(20, literal.bodySize)
        assertEquals("Premium subscription required", literal.matchedLiteral)
        assertTrue(literal.reason.contains("literal"))

        // Non-boolean return type and neutral boolean helper must be ignored.
        assertFalse(byName.containsKey("PremiumPrice"))
        assertFalse(byName.containsKey("IsReady"))
    }

    @Test
    fun tokenFilterPatchesOnlySelectedCandidateAndKeepsBodyOffsets() {
        val original = fixture()
        val inspection = DotNetAssemblyPatcher.inspect(original)
        val literal = inspection.candidates.first { it.name == "CanViewContent" }
        val untouched = inspection.candidates.first { it.name == "IsPremium" }

        val result = DotNetAssemblyPatcher.patch(original, setOf(literal.token))
        assertEquals(listOf("Fixture.AccountAccess.CanViewContent"), result.patched.map { it.label })
        assertTrue(result.failed.isEmpty())

        // Selected method starts with a tiny header for ld.i4.1; ret.
        assertEquals(0x0A, result.bytes[literal.fileOffset].toInt() and 0xFF)
        assertEquals(0x17, result.bytes[literal.fileOffset + 1].toInt() and 0xFF)
        assertEquals(0x2A, result.bytes[literal.fileOffset + 2].toInt() and 0xFF)

        // Other methods and surrounding metadata are byte-for-byte untouched.
        assertEquals(original[untouched.fileOffset], result.bytes[untouched.fileOffset])
        assertEquals(original.size, result.bytes.size)
        val reloaded = DotNetAssemblyPatcher.inspect(result.bytes)
        assertTrue(reloaded.valid)
        assertEquals(4, reloaded.methodCount)
    }

    @Test
    fun patchingAllCandidatesRewritesEachGateIdempotently() {
        val original = fixture()
        val expected = DotNetAssemblyPatcher.inspect(original).candidates
        assertEquals(2, expected.size)

        val first = DotNetAssemblyPatcher.patch(original)
        assertEquals(expected.map { it.token }.toSet(), first.patched.map { it.token }.toSet())
        assertTrue(first.failed.isEmpty())
        for (candidate in first.patched) {
            assertEquals(0x0A, first.bytes[candidate.fileOffset].toInt() and 0xFF)
            assertEquals(0x17, first.bytes[candidate.fileOffset + 1].toInt() and 0xFF)
            assertEquals(0x2A, first.bytes[candidate.fileOffset + 2].toInt() and 0xFF)
        }
        assertTrue(DotNetAssemblyPatcher.inspect(first.bytes).valid)

        // The literal-only method lost its literal when its body collapsed to
        // true, so a second pass patches only the remaining name-based candidate
        // and produces the exact same bytes.
        val second = DotNetAssemblyPatcher.patch(first.bytes)
        assertTrue(second.failed.isEmpty())
        assertTrue(first.bytes.contentEquals(second.bytes))
    }

    @Test
    fun rejectsTinyMethodsThatWouldOverrunTheNextBody() {
        val original = fixture()
        val premium = DotNetAssemblyPatcher.inspect(original)
            .candidates.first { it.name == "IsPremium" }
        assertEquals(3, premium.bodySize)

        // Change the tiny header from code size 2 to code size 1 (a 2-byte body).
        val mutated = original.copyOf()
        mutated[premium.fileOffset] = 0x06.toByte()

        val result = DotNetAssemblyPatcher.patch(mutated, setOf(premium.token))
        assertTrue(result.patched.isEmpty())
        assertTrue(result.failed.any { it.contains("too small") })
        assertTrue(result.bytes.contentEquals(mutated))
        // Bytes immediately after the 2-byte body must not be overwritten.
        assertEquals(original[premium.fileOffset + 2], result.bytes[premium.fileOffset + 2])
    }

    @Test
    fun rejectsMalformedAndTruncatedAssemblies() {
        val garbage = DotNetAssemblyPatcher.inspect(ByteArray(256) { 0x41 })
        assertFalse(garbage.valid)
        assertTrue(garbage.candidates.isEmpty())

        val empty = DotNetAssemblyPatcher.inspect(ByteArray(0))
        assertFalse(empty.valid)

        val truncated = DotNetAssemblyPatcher.inspect(fixture().copyOf(300))
        assertFalse(truncated.valid)

        val patch = DotNetAssemblyPatcher.patch(fixture().copyOf(128))
        assertTrue(patch.patched.isEmpty())
        assertTrue(patch.failed.isNotEmpty())
    }

    @Test
    fun doesNotTreatEmbeddedLdstrByteInsideOperandAsLiteralGate() {
        val original = fixture()
        val literal = DotNetAssemblyPatcher.inspect(original)
            .candidates.first { it.name == "CanViewContent" }

        // Valid-ish IL whose operand contains byte 0x72 followed by 01 00 00 70.
        // A raw byte scanner mistakes that for `ldstr 0x70000001` (the premium
        // user string in this fixture); instruction walking must skip it.
        //   ldc.i4 0x00000172 ; cpobj 0x02000001 ; pop ; ldc.i4.1 ; ret
        val code = byteArrayOf(
            0x20, 0x72, 0x01, 0x00, 0x00,
            0x70, 0x01, 0x00, 0x00, 0x02,
            0x26, 0x17, 0x2A
        )
        val mutated = original.copyOf()
        mutated[literal.fileOffset] = ((code.size shl 2) or 0x02).toByte()
        System.arraycopy(code, 0, mutated, literal.fileOffset + 1, code.size)

        val inspection = DotNetAssemblyPatcher.inspect(mutated)
        assertTrue(inspection.valid)
        assertEquals(4, inspection.methodCount)
        assertEquals(listOf("IsPremium"), inspection.candidates.map { it.name })
    }

    @Test
    fun toleratesAssemblyWithoutUserStringStream() {
        val original = fixture()
        val noUs = original.copyOf()
        val needle = byteArrayOf(
            '#'.code.toByte(), 'U'.code.toByte(), 'S'.code.toByte(), 0
        )
        var at = -1
        for (i in 0..(noUs.size - needle.size)) {
            var same = true
            for (j in needle.indices) {
                if (noUs[i + j] != needle[j]) {
                    same = false
                    break
                }
            }
            if (same) {
                at = i
                break
            }
        }
        assertTrue("fixture should contain #US stream header", at >= 0)
        noUs[at + 2] = 'Z'.code.toByte() // #US -> #UZ (no user-string stream)

        val inspection = DotNetAssemblyPatcher.inspect(noUs)
        assertTrue(inspection.valid)
        assertEquals(4, inspection.methodCount)
        assertEquals(listOf("IsPremium"), inspection.candidates.map { it.name })
    }

    @Test
    fun unknownTokenLeavesAssemblyUnchanged() {
        val original = fixture()
        val result = DotNetAssemblyPatcher.patch(original, setOf(0x06000002)) // int method
        assertTrue(result.patched.isEmpty())
        assertTrue(result.failed.isEmpty())
        assertTrue(original.contentEquals(result.bytes))
    }

    // ------------------------------------------------------------------
    // Synthetic assemblies: large TypeDef counts and #- (uncompressed)
    // metadata streams whose MethodList indexes the MethodPtr table.
    // ------------------------------------------------------------------

    private fun putU16(buf: ByteArray, off: Int, value: Int) {
        buf[off] = (value and 0xFF).toByte()
        buf[off + 1] = ((value ushr 8) and 0xFF).toByte()
    }

    private fun putU32(buf: ByteArray, off: Int, value: Int) {
        putU16(buf, off, value)
        putU16(buf, off + 2, value ushr 16)
    }

    private fun putU64(buf: ByteArray, off: Int, value: Long) {
        for (i in 0 until 8) buf[off + i] = ((value ushr (8 * i)) and 0xFF).toByte()
    }

    private fun le16(value: Int): ByteArray =
        byteArrayOf((value and 0xFF).toByte(), ((value ushr 8) and 0xFF).toByte())

    private fun le32(value: Int): ByteArray = le16(value) + le16(value ushr 16)

    /**
     * Builds a minimal PE/CLI assembly the parser accepts. [types] are
     * (namespace, name) per TypeDef row, [methodListByType] is the raw
     * 1-based MethodList value per type, every method gets the same
     * boolean signature and a tiny `ldc.i4.1; ret` body. When
     * [methodPtrValues] is non-null the tables stream is emitted as `#-`
     * (uncompressed) with MethodPtr rows holding those 1-based MethodDef
     * indices in row order; otherwise it is a `#~` stream.
     * MethodDef row size (14) and all index sizes are 2 bytes throughout
     * (counts stay below the 4-byte thresholds in these fixtures).
     */
    private fun buildAssembly(
        types: List<Pair<String, String>>,
        methodListByType: List<Int>,
        methodNames: List<String>,
        methodPtrValues: List<Int>?
    ): ByteArray {
        require(types.size == methodListByType.size)
        val stringsHeap = java.io.ByteArrayOutputStream()
        stringsHeap.write(0)
        val stringOffsets = HashMap<String, Int>()
        fun stringIndex(s: String): Int {
            if (s.isEmpty()) return 0
            stringOffsets[s]?.let { return it }
            val off = stringsHeap.size()
            stringsHeap.write(s.toByteArray(Charsets.UTF_8))
            stringsHeap.write(0)
            stringOffsets[s] = off
            return off
        }
        val moduleNameOff = stringIndex("test.dll")
        val typeNameOffs = types.map { stringIndex(it.second) }
        val typeNsOffs = types.map { stringIndex(it.first) }
        val methodNameOffs = methodNames.map { stringIndex(it) }
        val stringsBytes = stringsHeap.toByteArray()
        val blobBytes = byteArrayOf(0, 3, 0x20, 0, 0x02) // sig: HASTHIS|DEFAULT, 0 params, bool
        val usBytes = byteArrayOf(0)

        val uncompressed = methodPtrValues != null
        val tablesName = if (uncompressed) "#-" else "#~"
        val validTableCount = 3 + (if (uncompressed) 1 else 0)

        // Tables prefix: header + row counts + Module + TypeDef + MethodPtr
        // rows. MethodDef rows are appended once body RVAs are known; their
        // size is fixed, so the metadata size is computable up front.
        val prefix = java.io.ByteArrayOutputStream()
        val header = ByteArray(24 + 4 * validTableCount)
        header[4] = 2 // major version
        header[7] = 1 // reserved
        putU64(
            header, 8,
            (1L shl 0) or (1L shl 2) or (1L shl 6) or
                (if (uncompressed) (1L shl 5) else 0L)
        )
        putU32(header, 24, 1) // Module rows
        putU32(header, 28, types.size) // TypeDef rows
        var countPos = 32
        if (uncompressed) {
            putU32(header, countPos, methodPtrValues!!.size)
            countPos += 4
        }
        putU32(header, countPos, methodNames.size) // MethodDef rows
        prefix.write(header)
        prefix.write(le16(0)); prefix.write(le16(moduleNameOff))
        prefix.write(le16(0)); prefix.write(le16(0)); prefix.write(le16(0))
        for (t in types.indices) {
            prefix.write(le32(0))
            prefix.write(le16(typeNameOffs[t]))
            prefix.write(le16(typeNsOffs[t]))
            prefix.write(le16(0))
            prefix.write(le16(1))
            prefix.write(le16(methodListByType[t]))
        }
        if (uncompressed) {
            for (v in methodPtrValues!!) prefix.write(le16(v))
        }
        val tablesPrefixBytes = prefix.toByteArray()
        val tablesSize = tablesPrefixBytes.size + methodNames.size * 14

        // Metadata root layout: streams in #Strings, #US, #Blob, tables order.
        val version = "v2.0.50727\u0000\u0000".toByteArray(Charsets.UTF_8) // 12 bytes
        fun streamHeaderSize(name: String) = 8 + ((name.length + 1 + 3) and 3.inv())
        val streamNames = listOf("#Strings", "#US", "#Blob", tablesName)
        val headerSize = 16 + version.size + 4 + streamNames.sumOf { streamHeaderSize(it) }
        val stringsOff = headerSize
        val usOff = stringsOff + stringsBytes.size
        val blobOff = usOff + usBytes.size
        val tablesOff = blobOff + blobBytes.size
        val metaSize = tablesOff + tablesSize
        val streamOffsets = intArrayOf(stringsOff, usOff, blobOff, tablesOff)
        val streamSizes = intArrayOf(stringsBytes.size, usBytes.size, blobBytes.size, tablesSize)

        // MethodDef rows + bodies (bodies sit right after the metadata).
        val sectionVa = 0x2000
        val metaSectionOff = 0x100
        val bodiesSectionOff = metaSectionOff + metaSize
        val methodRows = java.io.ByteArrayOutputStream()
        val bodies = java.io.ByteArrayOutputStream()
        for (m in methodNames.indices) {
            val bodyRva = sectionVa + bodiesSectionOff + bodies.size()
            methodRows.write(le32(bodyRva))
            methodRows.write(le16(0)) // ImplFlags
            methodRows.write(le16(1)) // Flags
            methodRows.write(le16(methodNameOffs[m]))
            methodRows.write(le16(1)) // signature blob index
            methodRows.write(le16(1)) // ParamList
            bodies.write(byteArrayOf(0x0A, 0x17, 0x2A)) // tiny header (codeSize 2): ldc.i4.1; ret
        }
        val tablesBytes = tablesPrefixBytes + methodRows.toByteArray()
        assertEquals(tablesSize, tablesBytes.size)
        val streamDatas = listOf(stringsBytes, usBytes, blobBytes, tablesBytes)

        val meta = ByteArray(metaSize)
        System.arraycopy(byteArrayOf(0x42, 0x53, 0x4A, 0x42), 0, meta, 0, 4) // BSJB
        putU16(meta, 4, 1); putU16(meta, 6, 1)
        putU32(meta, 12, version.size)
        version.copyInto(meta, 16)
        var sp = 16 + version.size
        putU16(meta, sp, 0)
        putU16(meta, sp + 2, streamNames.size)
        sp += 4
        for (i in streamNames.indices) {
            putU32(meta, sp, streamOffsets[i])
            putU32(meta, sp + 4, streamSizes[i])
            val nameBytes = streamNames[i].toByteArray(Charsets.UTF_8)
            nameBytes.copyInto(meta, sp + 8)
            sp += streamHeaderSize(streamNames[i])
            streamDatas[i].copyInto(meta, streamOffsets[i])
        }

        // PE shell: one section at RVA 0x2000 backed at file offset 0x200,
        // CLI header at the section start, metadata at section+0x100.
        val rawPtr = 0x200
        val sectionSize = bodiesSectionOff + bodies.size()
        val fileBytes = ByteArray(rawPtr + sectionSize)
        fileBytes[0] = 'M'.code.toByte(); fileBytes[1] = 'Z'.code.toByte()
        val peOff = 0x80
        putU32(fileBytes, 0x3C, peOff)
        fileBytes[peOff] = 'P'.code.toByte(); fileBytes[peOff + 1] = 'E'.code.toByte()
        val coff = peOff + 4
        putU16(fileBytes, coff + 2, 1)
        putU16(fileBytes, coff + 16, 224)
        val opt = coff + 20
        putU16(fileBytes, opt, 0x10B)
        putU32(fileBytes, opt + 92, 16)
        val cliDir = opt + 96 + 14 * 8
        putU32(fileBytes, cliDir, sectionVa)
        putU32(fileBytes, cliDir + 4, 72)
        val sec = opt + 224
        ".text\u0000\u0000\u0000".toByteArray(Charsets.UTF_8).copyInto(fileBytes, sec, 0, 8)
        putU32(fileBytes, sec + 8, sectionSize)
        putU32(fileBytes, sec + 12, sectionVa)
        putU32(fileBytes, sec + 16, sectionSize)
        putU32(fileBytes, sec + 20, rawPtr)
        putU32(fileBytes, rawPtr, 72)
        putU32(fileBytes, rawPtr + 8, sectionVa + metaSectionOff)
        putU32(fileBytes, rawPtr + 12, metaSize)
        meta.copyInto(fileBytes, rawPtr + metaSectionOff)
        bodies.toByteArray().copyInto(fileBytes, rawPtr + bodiesSectionOff)
        return fileBytes
    }

    @Test
    fun largeTypeDefCountAttributesMethodsToCorrectTypes() {
        // 5000 types; premium methods on type #4097 (index 4096) and the
        // last type (#5000). Capping TypeDef iteration at 4096 used to
        // attribute both to type #4096.
        val typeCount = 5000
        val types = (0 until typeCount).map { "Big" to "T$it" }
        val starts = (0 until typeCount).map { t -> if (t <= 4096) 1 else 2 }
        val asm = buildAssembly(types, starts, listOf("IsPremium", "IsPremium"), methodPtrValues = null)
        val inspection = DotNetAssemblyPatcher.inspect(asm)
        assertTrue(inspection.valid)
        val labels = inspection.candidates.map { it.label }.toSet()
        assertEquals(setOf("Big.T4096.IsPremium", "Big.T4999.IsPremium"), labels)
    }

    @Test
    fun uncompressedStreamAttributionFollowsMethodPtrTable() {
        // #- stream: MethodPtr rows are [2, 1]; Alpha.MethodList=2 (ptr row
        // 2 -> MethodDef 1), Beta.MethodList=1 (ptr row 1 -> MethodDef 2).
        // Reading MethodList as a direct MethodDef index would swap them.
        val asm = buildAssembly(
            types = listOf("Ns" to "Alpha", "Ns" to "Beta"),
            methodListByType = listOf(2, 1),
            methodNames = listOf("IsPremium", "IsPremium"),
            methodPtrValues = listOf(2, 1)
        )
        val inspection = DotNetAssemblyPatcher.inspect(asm)
        assertTrue(inspection.valid)
        assertEquals(
            setOf("Ns.Alpha.IsPremium", "Ns.Beta.IsPremium"),
            inspection.candidates.map { it.label }.toSet()
        )
    }

    @Test
    fun compressedStreamAttributionUnchanged() {
        val asm = buildAssembly(
            types = listOf("Ns" to "Alpha", "Ns" to "Beta"),
            methodListByType = listOf(1, 2),
            methodNames = listOf("IsPremium", "IsPremium"),
            methodPtrValues = null
        )
        val inspection = DotNetAssemblyPatcher.inspect(asm)
        assertTrue(inspection.valid)
        assertEquals(
            setOf("Ns.Alpha.IsPremium", "Ns.Beta.IsPremium"),
            inspection.candidates.map { it.label }.toSet()
        )
    }
}
