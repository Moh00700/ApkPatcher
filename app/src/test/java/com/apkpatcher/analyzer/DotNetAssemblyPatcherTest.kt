package com.apkpatcher.analyzer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure-JVM regression tests for [DotNetAssemblyPatcher] backed by the tiny
 * hand-built PE/CLI fixture at `src/test/resources/dotnet/gate-assembly.dll`
 * (regenerate with `python3 regression/make_dotnet_fixture.py`).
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
}
