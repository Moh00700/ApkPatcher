package com.apkpatcher.analyzer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PairIpNativePatcherTest {

    @Test
    fun rewritesArm64DirectTerminationSyscallToGetpid() {
        val movzX8Exit = 0xD2800000L or (93L shl 5) or 8L // mov x8, #93 (exit)
        val code = instructions(
            movzX8Exit,
            ARM64_SVC,
            0xD65F03C0L // ret
        )
        val elf = buildElf(ELF_MACHINE_AARCH64, code)

        val before = PairIpNativePatcher.inspect(elf)
        assertTrue(before.patchable)
        assertEquals(1, before.patches.size)
        assertEquals(CODE_OFFSET, before.patches[0].offset)
        assertTrue(before.syscallOffsets.contains(CODE_OFFSET + 4))

        val outcome = PairIpNativePatcher.patch("lib/arm64-v8a/libpairipcore.so", elf)
        val patched = outcome.bytes
        assertNotNull(patched)
        assertTrue(outcome.failed.isEmpty())
        assertEquals(1, outcome.applied.size)
        val out = patched!!
        assertEquals(
            0xD2800000L or (172L shl 5) or 8L,
            readU32(out, CODE_OFFSET)
        )

        val after = PairIpNativePatcher.inspect(out)
        assertFalse(after.patchable)
        assertTrue(after.syscallOffsets.contains(CODE_OFFSET + 4))
    }

    @Test
    fun rewritesArm64SharedWrapperArgumentToGetpid() {
        val movW0ExitGroup = 0x52800000L or (94L shl 5) // mov w0, #94
        // Code layout: mov w0,#94; bl wrapper; ret; wrapper: mov x8,x0; svc #0; ret
        val blPcVa = CODE_VADDR + 4
        val wrapperVa = CODE_VADDR + 12
        val imm26 = ((wrapperVa - blPcVa) / 4) and 0x03FFFFFFL
        val blWrapper = 0x94000000L or imm26
        val code = instructions(
            movW0ExitGroup,
            blWrapper,
            0xD65F03C0L,
            0xAA0003E8L, // mov x8, x0
            ARM64_SVC,
            0xD65F03C0L
        )
        val elf = buildElf(ELF_MACHINE_AARCH64, code)

        val before = PairIpNativePatcher.inspect(elf)
        assertTrue(before.patchable)
        assertEquals(1, before.patches.size)
        assertEquals(CODE_OFFSET, before.patches[0].offset)

        val outcome = PairIpNativePatcher.patch("lib/arm64-v8a/libpairipcore.so", elf)
        val patched = outcome.bytes
        assertNotNull(patched)
        val out = patched!!
        assertEquals(
            0x52800000L or (172L shl 5),
            readU32(out, CODE_OFFSET)
        )
        assertFalse(PairIpNativePatcher.inspect(out).patchable)
    }

    @Test
    fun rewritesArm32MovwAndThumbTerminationSyscalls() {
        // ARM: movw r7, #248 (exit_group); svc #0
        val movwR7ExitGroup = 0xE3007000L or ((248L and 0xF000L) shl 4) or (248L and 0xFFFL)
        val armCode = instructions(movwR7ExitGroup, 0xEF000000L)
        val armElf = buildElf(ELF_MACHINE_ARM, armCode)

        val armOutcome = PairIpNativePatcher.patch("lib/armeabi-v7a/libpairipcore.so", armElf)
        val armPatched = armOutcome.bytes
        assertNotNull(armPatched)
        val armOut = armPatched!!
        assertEquals(0xE3007014L, readU32(armOut, CODE_OFFSET))
        assertFalse(PairIpNativePatcher.inspect(armOut).patchable)

        // Thumb: movs r7, #238 (tkill); svc #0 (halfword encoding)
        val thumb = byteArrayOf(
            0xEE.toByte(), 0x27, // movs r7, #238
            0x00, 0xDF.toByte()  // svc #0
        )
        val thumbElf = buildElf(ELF_MACHINE_ARM, thumb)
        val thumbOutcome = PairIpNativePatcher.patch("lib/armeabi-v7a/libpairipcore.so", thumbElf)
        val thumbPatched = thumbOutcome.bytes
        assertNotNull(thumbPatched)
        val thumbOut = thumbPatched!!
        assertEquals(0x2714, readU16(thumbOut, CODE_OFFSET))
        assertFalse(PairIpNativePatcher.inspect(thumbOut).patchable)
    }

    @Test
    fun rewritesThumb2MovwTgkillToGetpid() {
        // Thumb-2 movw r7, #268 (tgkill): hw1=0xF240, hw2=0x070C, then svc #0.
        // 268 does not fit the 8-bit movs immediate, so only MOVW can encode it.
        val thumb = byteArrayOf(
            0x40, 0xF2.toByte(), // movw r7, #268 (first halfword, LE)
            0x0C, 0x17, // second halfword: imm3=001, Rd=r7, imm8=0x0C
            0x00, 0xDF.toByte() // svc #0
        )
        val elf = buildElf(ELF_MACHINE_ARM, thumb)
        val before = PairIpNativePatcher.inspect(elf)
        assertTrue(before.patchable)
        assertEquals(1, before.patches.size)

        val outcome = PairIpNativePatcher.patch("lib/armeabi-v7a/libpairipcore.so", elf)
        val patched = outcome.bytes
        assertNotNull(patched)
        val out = patched!!
        // imm16 rewritten to getpid (20): imm8 low byte becomes 0x14.
        assertEquals(0x14, out[CODE_OFFSET + 2].toInt() and 0xFF)
        // imm3 cleared: getpid (20) fits in imm8, so the high byte is
        // just Rd = r7 (0x07).
        assertEquals(0x07, out[CODE_OFFSET + 3].toInt() and 0xFF)
        assertFalse(PairIpNativePatcher.inspect(out).patchable)
    }

    @Test
    fun rewritesX86PushPopSyscallNumberToGetpid() {
        // x86-64: push 60 (exit); pop rax; syscall
        val code64 = byteArrayOf(
            0x6A, 60, 0x58, // push 60; pop rax
            0x0F, 0x05 // syscall
        )
        val elf64 = buildElf(ELF_MACHINE_X86_64, code64)
        val before64 = PairIpNativePatcher.inspect(elf64)
        assertTrue(before64.patchable)
        assertEquals(1, before64.patches.size)
        val out64 = PairIpNativePatcher.patch("lib/x86_64/libpairipcore.so", elf64).bytes
        assertNotNull(out64)
        assertEquals(39, out64!![CODE_OFFSET + 1].toInt() and 0xFF) // x86-64 getpid
        assertFalse(PairIpNativePatcher.inspect(out64).patchable)

        // x86-32: push 1 (exit); pop eax; int 0x80
        val code32 = byteArrayOf(
            0x6A, 1, 0x58, // push 1; pop eax
            0xCD.toByte(), 0x80.toByte() // int 0x80
        )
        val elf32 = buildElf(ELF_MACHINE_X86, code32)
        val before32 = PairIpNativePatcher.inspect(elf32)
        assertTrue(before32.patchable)
        val out32 = PairIpNativePatcher.patch("lib/x86/libpairipcore.so", elf32).bytes
        assertNotNull(out32)
        assertEquals(20, out32!![CODE_OFFSET + 1].toInt() and 0xFF) // i386 getpid
        assertFalse(PairIpNativePatcher.inspect(out32).patchable)
    }

    @Test
    fun pltTerminationImportsAreReportedAsHints() {
        val elf = buildElfWithDynsym(
            byteArrayOf(0xC0.toByte(), 0x03, 0x5F, 0xD6.toByte()), // arm64 ret
            listOf("abort" to 0, "exit" to 0, "puts" to 1)
        )
        val inspection = PairIpNativePatcher.inspect(elf)
        // Undefined (shndx=0) abort/exit are PLT imports; defined puts is not.
        assertEquals(listOf("abort", "exit"), inspection.pltHints)
    }

    @Test
    fun rewritesX8664TerminationSyscallImmediateToGetpid() {
        val code = byteArrayOf(
            0xB8.toByte(), 60, 0, 0, 0, // mov eax, #60 (exit)
            0x0F, 0x05                  // syscall
        )
        val elf = buildElf(ELF_MACHINE_X86_64, code)

        val before = PairIpNativePatcher.inspect(elf)
        assertTrue(before.patchable)
        assertEquals(1, before.patches.size)

        val outcome = PairIpNativePatcher.patch("lib/x86_64/libpairipcore.so", elf)
        val patched = outcome.bytes
        assertNotNull(patched)
        val out = patched!!
        assertEquals(39, out[CODE_OFFSET + 1].toInt() and 0xFF)
        assertEquals(0, out[CODE_OFFSET + 2].toInt() and 0xFF)
        assertFalse(PairIpNativePatcher.inspect(out).patchable)
    }

    @Test
    fun rewritesX8632TerminationSyscallImmediateToGetpid() {
        val code = byteArrayOf(
            0xB8.toByte(), 1, 0, 0, 0, // mov eax, #1 (exit)
            0xCD.toByte(), 0x80.toByte() // int 0x80
        )
        val elf = buildElf(ELF_MACHINE_X86, code)

        val before = PairIpNativePatcher.inspect(elf)
        assertTrue(before.patchable)
        assertEquals(1, before.patches.size)
        assertTrue(before.syscallOffsets.contains(CODE_OFFSET + 5))

        val outcome = PairIpNativePatcher.patch("lib/x86/libpairipcore.so", elf)
        val patched = outcome.bytes
        assertNotNull(patched)
        val out = patched!!
        assertEquals(20, out[CODE_OFFSET + 1].toInt() and 0xFF) // i386 getpid
        assertEquals(0, out[CODE_OFFSET + 2].toInt() and 0xFF)
        assertFalse(PairIpNativePatcher.inspect(out).patchable)
    }

    @Test
    fun customRvaPatchWritesBytesAtVirtualAddress() {
        val code = byteArrayOf(0x55, 0x48, 0x89.toByte(), 0xE5.toByte())
        val elf = buildElf(ELF_MACHINE_X86_64, code)

        val outcome = PairIpNativePatcher.patchAtRva(
            elf,
            CODE_VADDR,
            byteArrayOf(0x90.toByte(), 0x90.toByte())
        )
        val patched = outcome.bytes
        assertNotNull(patched)
        assertTrue(outcome.detail.contains("RVA"))
        val out = patched!!
        assertEquals(0x90, out[CODE_OFFSET].toInt() and 0xFF)
        assertEquals(0x90, out[CODE_OFFSET + 1].toInt() and 0xFF)
        // Bytes after the patched range are untouched.
        assertEquals(0x89, out[CODE_OFFSET + 2].toInt() and 0xFF)
    }

    @Test
    fun customRvaPatchRejectsUnmappedAndOverrunningAddresses() {
        val elf = buildElf(ELF_MACHINE_X86_64, byteArrayOf(0x55, 0x48))

        val unmapped = PairIpNativePatcher.patchAtRva(elf, 0x9000L, byteArrayOf(0x90.toByte()))
        assertNull(unmapped.bytes)
        assertTrue(unmapped.detail.contains("not inside a mapped segment"))

        val overrun = PairIpNativePatcher.patchAtRva(
            elf,
            CODE_VADDR + 1,
            byteArrayOf(0x90.toByte(), 0x90.toByte())
        )
        assertNull(overrun.bytes)
    }

    @Test
    fun parseHexBytesAcceptsSpacedHexAndRejectsGarbage() {
        assertEquals(
            listOf(0x31.toByte(), 0xC0.toByte(), 0xC3.toByte()),
            PairIpNativePatcher.parseHexBytes("31 C0 C3")?.toList()
        )
        assertEquals(
            listOf(0x90.toByte(), 0x90.toByte()),
            PairIpNativePatcher.parseHexBytes("90:90")?.toList()
        )
        assertNull(PairIpNativePatcher.parseHexBytes("123"))
        assertNull(PairIpNativePatcher.parseHexBytes("zz"))
        assertNull(PairIpNativePatcher.parseHexBytes(""))
    }

    @Test
    fun rejectsNonElfInputAndReportsNonPatchableElf() {
        val bad = "not an elf".toByteArray()
        val badInspect = PairIpNativePatcher.inspect(bad)
        assertFalse(badInspect.patchable)
        assertTrue(badInspect.detail.contains("not a valid ELF"))

        val badOutcome = PairIpNativePatcher.patch("lib/arm64-v8a/libpairipcore.so", bad)
        assertNull(badOutcome.bytes)
        assertTrue(badOutcome.applied.isEmpty())

        // Valid x86-64 ELF with a syscall but no inline termination number.
        val noInline = buildElf(ELF_MACHINE_X86_64, byteArrayOf(0x0F, 0x05))
        val noInlineInspect = PairIpNativePatcher.inspect(noInline)
        assertFalse(noInlineInspect.patchable)
        assertTrue(noInlineInspect.syscallOffsets.isNotEmpty())
        assertNull(PairIpNativePatcher.patch("lib/x86_64/libpairipcore.so", noInline).bytes)
    }

    private fun instructions(vararg words: Long): ByteArray {
        val out = ByteArray(words.size * 4)
        for ((i, word) in words.withIndex()) writeU32(out, i * 4, word)
        return out
    }

    /**
     * Appends a minimal .dynsym/.dynstr section pair to a buildElf AArch64
     * image. [symbols] are (name, shndx); shndx 0 = undefined (PLT import).
     */
    private fun buildElfWithDynsym(code: ByteArray, symbols: List<Pair<String, Int>>): ByteArray {
        val base = buildElf(ELF_MACHINE_AARCH64, code)
        val dynstr = java.io.ByteArrayOutputStream()
        dynstr.write(0)
        val nameOffs = symbols.map { (name, _) ->
            val off = dynstr.size()
            dynstr.write(name.toByteArray(Charsets.US_ASCII))
            dynstr.write(0)
            off
        }
        val dynstrBytes = dynstr.toByteArray()
        val dynsymOff = base.size + dynstrBytes.size
        val dynsym = ByteArray(24 * (symbols.size + 1)) // entry 0 = null symbol
        symbols.forEachIndexed { idx, (_, shndx) ->
            val p = (idx + 1) * 24
            writeU32(dynsym, p, nameOffs[idx].toLong())
            dynsym[p + 4] = 0x12 // GLOBAL FUNC
            writeU16(dynsym, p + 6, shndx)
        }
        val shoff = dynsymOff + dynsym.size
        val out = ByteArray(shoff + 64 * 3)
        base.copyInto(out)
        dynstrBytes.copyInto(out, base.size)
        dynsym.copyInto(out, dynsymOff)
        // ELF header: e_shoff@40, e_shentsize@58, e_shnum@60.
        writeU64(out, 40, shoff.toLong())
        writeU16(out, 58, 64)
        writeU16(out, 60, 3)
        // Section headers: [0] null, [1] .dynsym (type 11, link 2), [2] .dynstr (type 3).
        fun section(index: Int, type: Int, offset: Int, size: Int, link: Int, entsize: Int) {
            val p = shoff + index * 64
            writeU32(out, p + 4, type.toLong())
            writeU64(out, p + 24, offset.toLong())
            writeU64(out, p + 32, size.toLong())
            writeU32(out, p + 40, link.toLong())
            writeU64(out, p + 56, entsize.toLong())
        }
        section(1, 11, dynsymOff, dynsym.size, link = 2, entsize = 24)
        section(2, 3, base.size, dynstrBytes.size, link = 0, entsize = 0)
        return out
    }

    private fun buildElf(machine: Int, code: ByteArray): ByteArray {
        val is64 = machine == ELF_MACHINE_AARCH64 || machine == ELF_MACHINE_X86_64
        val phoff = if (is64) 64 else 52
        val phentsize = if (is64) 56 else 32
        val out = ByteArray(CODE_OFFSET + code.size)
        out[0] = 0x7F
        out[1] = 'E'.code.toByte()
        out[2] = 'L'.code.toByte()
        out[3] = 'F'.code.toByte()
        out[4] = (if (is64) 2 else 1).toByte()
        out[5] = 1 // little-endian
        out[6] = 1
        writeU16(out, 16, 3) // ET_DYN
        writeU16(out, 18, machine)
        writeU32(out, 20, 1)
        if (is64) {
            writeU64(out, 24, CODE_VADDR)
            writeU64(out, 32, phoff.toLong())
            writeU16(out, 52, 64)
            writeU16(out, 54, phentsize)
            writeU16(out, 56, 1)
            writeU32(out, phoff, 1) // PT_LOAD
            writeU32(out, phoff + 4, 5) // R | X
            writeU64(out, phoff + 8, CODE_OFFSET.toLong())
            writeU64(out, phoff + 16, CODE_VADDR)
            writeU64(out, phoff + 24, CODE_VADDR)
            writeU64(out, phoff + 32, code.size.toLong())
            writeU64(out, phoff + 40, code.size.toLong())
            writeU64(out, phoff + 48, 0x1000)
        } else {
            writeU32(out, 24, CODE_VADDR)
            writeU32(out, 28, phoff.toLong())
            writeU16(out, 40, 52)
            writeU16(out, 42, phentsize)
            writeU16(out, 44, 1)
            writeU32(out, phoff, 1) // PT_LOAD
            writeU32(out, phoff + 4, CODE_OFFSET.toLong())
            writeU32(out, phoff + 8, CODE_VADDR)
            writeU32(out, phoff + 12, CODE_VADDR)
            writeU32(out, phoff + 16, code.size.toLong())
            writeU32(out, phoff + 20, code.size.toLong())
            writeU32(out, phoff + 24, 5) // R | X
            writeU32(out, phoff + 28, 0x1000)
        }
        code.copyInto(out, CODE_OFFSET)
        return out
    }

    private fun readU16(data: ByteArray, offset: Int): Int =
        (data[offset].toInt() and 0xFF) or ((data[offset + 1].toInt() and 0xFF) shl 8)

    private fun readU32(data: ByteArray, offset: Int): Long =
        (data[offset].toLong() and 0xFF) or
            ((data[offset + 1].toLong() and 0xFF) shl 8) or
            ((data[offset + 2].toLong() and 0xFF) shl 16) or
            ((data[offset + 3].toLong() and 0xFF) shl 24)

    private fun writeU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = (value and 0xFF).toByte()
        data[offset + 1] = ((value ushr 8) and 0xFF).toByte()
    }

    private fun writeU32(data: ByteArray, offset: Int, value: Long) {
        for (i in 0 until 4) {
            data[offset + i] = ((value ushr (8 * i)) and 0xFF).toByte()
        }
    }

    private fun writeU64(data: ByteArray, offset: Int, value: Long) {
        for (i in 0 until 8) {
            data[offset + i] = ((value ushr (8 * i)) and 0xFF).toByte()
        }
    }

    companion object {
        private const val CODE_OFFSET = 0x100
        private const val CODE_VADDR = 0x1000L
        private const val ELF_MACHINE_AARCH64 = 0xB7
        private const val ELF_MACHINE_ARM = 0x28
        private const val ELF_MACHINE_X86_64 = 0x3E
        private const val ELF_MACHINE_X86 = 0x03
        private const val ARM64_SVC = 0xD4000001L
    }
}
