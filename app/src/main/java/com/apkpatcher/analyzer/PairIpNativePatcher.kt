package com.apkpatcher.analyzer

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.Locale
import java.util.zip.ZipFile

/**
 * Best-effort native patcher for PairIP's `libpairipcore.so`.
 *
 * PairIP's native library uses direct syscalls for anti-debug and process
 * termination. Its wrappers frequently load the syscall number inline with a
 * `mov` (either straight into `x8`/`rax` before `svc`/`syscall`, or into the
 * first argument register before calling a shared syscall wrapper). Rewriting
 * only the termination syscall numbers (`exit`, `exit_group`, `kill`, `tkill`,
 * `tgkill`) to `getpid` turns PairIP's self-termination paths into harmless
 * calls without removing the library or its VM.
 *
 * The patcher never tries to decrypt the PairIP VM bytecode, rewrite
 * `JNI_OnLoad`/`RegisterNatives`, or touch symbols. Everything is an in-place
 * instruction edit of the same size, and every result is re-parsed and checked
 * before the APK is repacked.
 */
object PairIpNativePatcher {
    const val PATCH_ENGINE = "elf"

    /** Patch engine value for user-specified raw RVA patches (see [patchAtRva]). */
    const val PATCH_ENGINE_RVA = "elf-rva"
    private const val MAX_LIB_BYTES = 16 * 1024 * 1024
    private const val MAX_ZIP_ENTRIES = 8000

    // AArch64
    private const val ARM64_SVC = 0xD4000001L
    private const val ARM64_MOVZ_BASE = 0x52800000L
    private const val ARM64_MOVK_BASE = 0x72800000L
    private const val ARM64_MOVN_BASE = 0x12800000L
    private const val ARM64_GETPID = 172L
    private val ARM64_KILL_NR = mapOf(
        93L to "exit",
        94L to "exit_group",
        129L to "kill",
        130L to "tkill",
        131L to "tgkill"
    )

    // ARM (32-bit)
    private const val ARM_SVC = 0xEF000000L
    private const val ARM_GETPID = 20L
    private val ARM_KILL_NR = mapOf(
        1L to "exit",
        37L to "kill",
        238L to "tkill",
        248L to "exit_group",
        268L to "tgkill"
    )

    // x86-64
    private const val X86_64_GETPID = 39L
    private val X86_64_KILL_NR = mapOf(
        60L to "exit",
        62L to "kill",
        200L to "tkill",
        231L to "exit_group",
        234L to "tgkill"
    )

    // x86 (32-bit)
    private const val X86_GETPID = 20L
    private val X86_KILL_NR = mapOf(
        1L to "exit",
        37L to "kill",
        252L to "exit_group",
        258L to "tkill",
        270L to "tgkill"
    )

    private val MARKERS = listOf(
        "JNI_OnLoad",
        "executeVM",
        "RegisterNatives",
        "com/pairip/VMRunner",
        "/proc/self/maps",
        "/proc/self/status",
        "frida",
        "gadget",
        "dlvsym",
        "libpairipcore"
    )

    data class PlannedEdit(
        val offset: Int,
        val originalBits: Long,
        val patchedBits: Long,
        val size: Int,
        val patchedBytes: ByteArray,
        val description: String
    )

    data class Inspection(
        val arch: String = "",
        val detail: String = "",
        val patches: List<PlannedEdit> = emptyList(),
        val syscallOffsets: List<Int> = emptyList(),
        val markers: List<String> = emptyList(),
        /** Undefined libc termination imports (abort/exit/kill/…) resolved via PLT/GOT. */
        val pltHints: List<String> = emptyList()
    ) {
        val patchable: Boolean get() = patches.isNotEmpty()
    }

    data class PatchOutcome(
        val bytes: ByteArray?,
        val applied: List<String>,
        val failed: List<String>,
        val verification: List<String>,
        val detail: String
    )

    /** Result of a user-specified raw RVA patch: patched bytes, or null plus the reason. */
    data class RvaPatchOutcome(
        val bytes: ByteArray?,
        val detail: String
    )

    private data class Segment(
        val offset: Int,
        val vaddr: Long,
        val fileSize: Int,
        val executable: Boolean
    )

    private data class Elf(
        val is64: Boolean,
        val le: Boolean,
        val machine: Int,
        val segments: List<Segment>
    )

    suspend fun scan(apkFile: File, manifestApk: File = apkFile): List<AnalysisResult> = withContext(Dispatchers.IO) {
        val libs = ArrayList<Pair<String, ByteArray>>()
        try {
            ZipFile(apkFile).use { zip ->
                val entries = zip.entries()
                var inspected = 0
                while (entries.hasMoreElements() && inspected < MAX_ZIP_ENTRIES) {
                    inspected++
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    val name = entry.name
                    if (!isPairIpLibraryName(name)) continue
                    if (entry.size <= 0 || entry.size > MAX_LIB_BYTES) continue
                    val bytes = try {
                        zip.getInputStream(entry).use { it.readBytes() }
                    } catch (_: Throwable) {
                        continue
                    }
                    if (bytes.isNotEmpty()) libs.add(name to bytes)
                }
            }
        } catch (_: Throwable) {
            return@withContext emptyList()
        }
        if (libs.isEmpty()) return@withContext emptyList()
        val manifestRedirect = try {
            PairIpManifestRedirect.redirectTarget(manifestApk)
        } catch (_: Throwable) {
            null
        }
        libs.sortedWith(
            compareBy<Pair<String, ByteArray>> { abiPriority(it.first) }
                .thenBy { it.first }
        ).map { (name, bytes) -> finding(name, bytes, manifestRedirect) }
    }

    fun inspect(bytes: ByteArray): Inspection = analyze(bytes)

    fun patch(entryName: String, bytes: ByteArray): PatchOutcome {
        val plan = analyze(bytes)
        if (plan.patches.isEmpty()) {
            return PatchOutcome(null, emptyList(), emptyList(), emptyList(), plan.detail)
        }
        val patched = bytes.copyOf()
        val failed = ArrayList<String>()
        for (edit in plan.patches) {
            if (edit.offset < 0 || edit.offset + edit.size > patched.size ||
                edit.patchedBytes.size != edit.size
            ) {
                failed.add("invalid rewrite range @ 0x${edit.offset.toString(16)}")
                continue
            }
            System.arraycopy(edit.patchedBytes, 0, patched, edit.offset, edit.size)
        }
        if (failed.isNotEmpty()) {
            return PatchOutcome(null, emptyList(), failed, emptyList(), plan.detail)
        }

        val after = analyze(patched)
        if (after.patches.isNotEmpty()) {
            failed.add(
                "verification failed: ${after.patches.size} termination syscall rewrite(s) still match after patching"
            )
            return PatchOutcome(null, emptyList(), failed, emptyList(), plan.detail)
        }
        val applied = plan.patches.map { it.description }
        val verification = ArrayList<String>()
        verification.add(
            "$entryName ok: ELF re-parsed (${after.arch.ifBlank { "unknown" }}), " +
                "${applied.size} syscall rewrite(s) verified, " +
                "${after.syscallOffsets.size} syscall site(s) intact"
        )
        return PatchOutcome(patched, applied, failed, verification, after.detail)
    }

    // ---------------------------------------------------------------------
    // Finding
    // ---------------------------------------------------------------------

    private fun isPairIpLibraryName(name: String): Boolean {
        if (!name.startsWith("lib/")) return false
        val base = name.substringAfterLast('/').lowercase(Locale.US)
        return base.startsWith("libpairipcore") && base.endsWith(".so")
    }

    private fun abiPriority(entryName: String): Int = when (entryName.split('/').getOrNull(1)) {
        "arm64-v8a" -> 0
        "armeabi-v7a" -> 1
        "x86_64" -> 2
        "x86" -> 3
        else -> 4
    }

    private fun finding(
        entryName: String,
        bytes: ByteArray,
        manifestRedirect: String? = null
    ): AnalysisResult {
        val abi = entryName.split('/').getOrNull(1).orEmpty()
        val ins = analyze(bytes)
        val syscallPatchable = ins.patchable
        val canPatch = syscallPatchable || manifestRedirect != null
        val arch = ins.arch.ifBlank { "unknown arch" }
        val patchText = ins.patches.take(4).joinToString("; ") { it.description }

        val description = if (syscallPatchable) {
            "Native PairIP protection library ($abi, $arch). AUTO-PATCH rewrites ${ins.patches.size} inline " +
                "termination syscall number(s) to getpid and redirects the PairIP manifest application wrapper " +
                "to its app-owned superclass where present. The PairIP VM bytecode stays in place."
        } else if (manifestRedirect != null) {
            "Native PairIP protection library ($abi, $arch). No inline termination syscall number was matched, " +
                "but AUTO-PATCH redirects the manifest application wrapper to the app-owned class " +
                "`$manifestRedirect` (skipping the PairIP startup hook). The native library bytes stay unchanged."
        } else {
            "Native PairIP protection library ($abi, $arch). No inline termination syscall number was matched, " +
                "so no safe automatic .so rewrite applies." +
                if (ins.syscallOffsets.isNotEmpty()) {
                    " ${ins.syscallOffsets.size} syscall instruction(s) are present."
                } else {
                    ""
                }
        }

        val steps = ArrayList<String>()
        steps.add(
            "$entryName is the native PairIP library ($abi, $arch, ${bytes.size} bytes). It hosts the PairIP VM, " +
                "syscall-based anti-debug/termination and native repack checks."
        )
        if (syscallPatchable) {
            steps.add(
                "AUTO-PATCH rewrites ${ins.patches.size} inline termination syscall number(s) ($patchText): " +
                    "exit / exit_group / kill / tkill / tgkill become getpid, so PairIP's native termination " +
                    "paths return harmlessly instead of killing the process."
            )
            steps.add(
                "The APK is repacked with valid ZIP CRC-32 fields and 16 KB-aligned native libraries, " +
                    "then signed with APK Signature Scheme v1+v2."
            )
            steps.add(
                "If the manifest uses `com.pairip.application.Application` and that shell extends an app-owned " +
                    "Application class, AUTO-PATCH also redirects `<application android:name>` to the real class, " +
                    "skipping PairIP's startup attachBaseContext hook."
            )
            steps.add(
                "The library and PairIP VM bytecode stay in place. If the app still aborts inside " +
                    "libpairipcore.so, a native integrity path without an inline syscall number remains; " +
                    "inspect it in Ghidra/IDA on a copy you own."
            )
        } else if (manifestRedirect != null) {
            steps.add(
                "No inline termination syscall number matched, so the library bytes are left unchanged. " +
                    "AUTO-PATCH instead redirects `<application android:name>` from " +
                    "`com.pairip.application.Application` to `$manifestRedirect`, skipping PairIP's " +
                    "startup attachBaseContext hook."
            )
            steps.add(
                "The APK is repacked with valid ZIP CRC-32 fields and 16 KB-aligned native libraries, " +
                    "then signed with APK Signature Scheme v1+v2."
            )
            steps.add(
                "If the app still invokes PairIP's native checks from its own code, inspect libpairipcore.so " +
                    "in Ghidra/IDA on a copy you own."
            )
        } else {
            steps.add(
                "No inline termination syscall number could be rewritten in this build " +
                    "(${ins.syscallOffsets.size} syscall site(s) may be dynamically dispatched, or this ABI is " +
                    "not supported by the native rewriter)."
            )
            steps.add(
                "Manual analysis: open $entryName in Ghidra/IDA, locate the SVC #0 / syscall wrapper, and patch " +
                    "the termination/anti-debug callers (or use a runtime hook such as pairipfix)."
            )
        }
        if (ins.pltHints.isNotEmpty()) {
            steps.add(
                "PLT/GOT termination imports present: ${ins.pltHints.joinToString(", ")}@plt. " +
                    "These libc paths bypass the inline-syscall rewrites above; if the app still " +
                    "aborts, hook them at runtime (Frida on abort/exit/kill) or stub their GOT " +
                    "entries in a native workflow."
            )
        }
        steps.add(
            "Keep lib/*/libpairipcore.so entry names unchanged and 16 KB aligned; ApkPatcher handles both when " +
                "repacking and signing. Native VM bytecode and server-side license decisions are not modified."
        )

        val evidence = ArrayList<String>()
        evidence.add("library: $entryName (${bytes.size} bytes)")
        evidence.add("elf: ${ins.detail}")
        if (ins.syscallOffsets.isNotEmpty()) {
            val shown = ins.syscallOffsets.take(6).joinToString(", ") { "0x${it.toString(16)}" }
            val more = if (ins.syscallOffsets.size > 6) " (+${ins.syscallOffsets.size - 6} more)" else ""
            evidence.add("syscall sites (file offsets): $shown$more")
        }
        ins.patches.take(4).forEach { evidence.add("rewrite: ${it.description}") }
        if (ins.markers.isNotEmpty()) {
            evidence.add("markers: ${ins.markers.take(6).joinToString(", ")}")
        }
        if (ins.pltHints.isNotEmpty()) {
            evidence.add("PLT/GOT termination imports: ${ins.pltHints.joinToString(", ")}")
        }
        if (manifestRedirect != null) {
            evidence.add("manifest redirect target: $manifestRedirect")
        }

        return AnalysisResult(
            type = AnalysisResult.Type.PAIRIP_NATIVE,
            location = entryName,
            method = "native ELF",
            confidence = when {
                syscallPatchable -> 95
                manifestRedirect != null -> 88
                else -> 82
            },
            description = description,
            patchHint = when {
                syscallPatchable ->
                    "Rewrite ${ins.patches.size} termination syscall number(s) to getpid in libpairipcore.so."
                manifestRedirect != null ->
                    "Redirect the manifest PairIP Application wrapper to $manifestRedirect."
                else ->
                    "Manual native analysis needed; the syscall dispatch is dynamic or this ABI is unsupported."
            },
            className = "Native ELF",
            classType = "",
            methodSignature = "native:$entryName",
            returnType = "",
            steps = steps,
            patchable = canPatch,
            autoSelect = canPatch,
            evidence = evidence,
            assetPath = entryName,
            patchEngine = PATCH_ENGINE
        )
    }

    /**
     * Writes raw user-supplied [replacement] bytes at virtual address [rva]
     * in this ELF, for manual Ghidra/IDA-guided patching. The address must
     * land fully inside an executable PT_LOAD segment's file-backed range;
     * the patched bytes are re-parsed before being handed back.
     */
    fun patchAtRva(bytes: ByteArray, rva: Long, replacement: ByteArray): RvaPatchOutcome {
        val elf = parseElf(bytes)
            ?: return RvaPatchOutcome(null, "not a valid ELF shared library")
        if (replacement.isEmpty()) {
            return RvaPatchOutcome(null, "empty patch bytes")
        }
        if (rva < 0 || rva > Long.MAX_VALUE - replacement.size) {
            return RvaPatchOutcome(null, "RVA 0x${rva.toString(16)} is out of range")
        }
        val seg = elf.segments.firstOrNull {
            rva >= it.vaddr && replacement.size.toLong() <= it.vaddr + it.fileSize.toLong() - rva
        } ?: return RvaPatchOutcome(
            null,
            "RVA 0x${rva.toString(16)} is not inside a mapped segment (or the patch overruns its end)"
        )
        if (!seg.executable) {
            return RvaPatchOutcome(null, "RVA 0x${rva.toString(16)} is not in an executable segment")
        }
        val offset = seg.offset + (rva - seg.vaddr).toInt()
        if (offset < 0 || offset + replacement.size > bytes.size) {
            return RvaPatchOutcome(null, "RVA 0x${rva.toString(16)} maps outside the file")
        }
        val patched = bytes.copyOf()
        replacement.copyInto(patched, offset)
        if (parseElf(patched) == null) {
            return RvaPatchOutcome(null, "patched ELF no longer parses; refusing the write")
        }
        return RvaPatchOutcome(
            patched,
            "patched ${replacement.size} byte(s) at RVA 0x${rva.toString(16)} " +
                "(file offset 0x${offset.toString(16)}, ${archOf(elf)})"
        )
    }

    /** Parses hex byte text like `"31 C0 C3"` or `"90:90"`; null when empty/odd/invalid. */
    internal fun parseHexBytes(text: String): ByteArray? {
        val clean = text.replace(Regex("[^0-9a-fA-F]"), "")
        if (clean.isEmpty() || clean.length % 2 != 0) return null
        return try {
            ByteArray(clean.length / 2) { i ->
                clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
        } catch (_: Throwable) {
            null
        }
    }

    // ---------------------------------------------------------------------
    // ELF analysis + patch planning
    // ---------------------------------------------------------------------

    private fun analyze(bytes: ByteArray): Inspection {
        val elf = parseElf(bytes)
            ?: return Inspection(detail = "not a valid ELF shared library")
        val arch = archOf(elf)
        val edits = LinkedHashMap<Int, PlannedEdit>()
        val syscalls = ArrayList<Int>()
        when {
            elf.is64 && elf.machine == 0xB7 -> planArm64(bytes, elf, edits, syscalls)
            !elf.is64 && elf.machine == 0x28 -> planArm32(bytes, elf, edits, syscalls)
            elf.is64 && elf.machine == 0x3E -> planX86_64(bytes, elf, edits, syscalls)
            !elf.is64 && elf.machine == 0x03 -> planX86(bytes, elf, edits, syscalls)
        }
        val patches = edits.values.sortedBy { it.offset }
        val sites = syscalls.distinct()
        val recognized = (elf.is64 && elf.machine == 0xB7) ||
            (!elf.is64 && elf.machine == 0x28) ||
            (elf.is64 && elf.machine == 0x3E) ||
            (!elf.is64 && elf.machine == 0x03)
        val detail = when {
            patches.isNotEmpty() ->
                "$arch ELF · ${patches.size} termination syscall rewrite(s) · ${sites.size} syscall site(s)"
            sites.isNotEmpty() ->
                "$arch ELF · ${sites.size} syscall site(s), no inline termination number matched"
            recognized ->
                "$arch ELF · no direct syscall pattern matched"
            else ->
                "$arch ELF · no native patch rule for this architecture"
        }
        return Inspection(
            arch = arch,
            detail = detail,
            patches = patches,
            syscallOffsets = sites,
            markers = findMarkers(bytes),
            pltHints = pltTerminationHints(bytes, elf)
        )
    }

    private fun archOf(elf: Elf): String = when (elf.machine) {
        0xB7 -> "AArch64"
        0x28 -> if (elf.is64) "ARM64" else "ARM"
        0x3E -> if (elf.is64) "x86-64" else "x86"
        0x03 -> "x86"
        0xF3 -> "RISC-V"
        else -> "ELF machine 0x${elf.machine.toString(16)}"
    }

    private val PLT_TERMINATION_SYMS = setOf("abort", "exit", "_exit", "kill", "raise")

    /**
     * Names of undefined dynsym imports that terminate the process via
     * libc PLT/GOT (abort/exit/_exit/kill/raise). These bypass the inline
     * syscall rewrites, so they are surfaced as hook hints: a native
     * workflow can stub the GOT entries (or Frida-hook the libc calls)
     * when the app still aborts after syscall patching.
     */
    private fun pltTerminationHints(bytes: ByteArray, elf: Elf): List<String> {
        val le = elf.le
        val is64 = elf.is64
        val shoff = if (is64) u64(bytes, 40, le) else u32(bytes, 32, le)
        val shentsize = if (is64) u16(bytes, 58, le) else u16(bytes, 46, le)
        val shnum = if (is64) u16(bytes, 60, le) else u16(bytes, 48, le)
        val minEnt = if (is64) 64 else 40
        if (shoff <= 0 || shentsize < minEnt || shnum <= 0 || shnum > 1024) return emptyList()

        fun sectionAt(index: Int): LongArray? {
            // Returns [type, offset, size, link, entsize] for section index.
            val off = shoff + index.toLong() * shentsize
            if (off < 0 || off + minEnt > bytes.size.toLong()) return null
            val p = off.toInt()
            return if (is64) {
                longArrayOf(
                    u32(bytes, p + 4, le),
                    u64(bytes, p + 24, le),
                    u64(bytes, p + 32, le),
                    u32(bytes, p + 40, le),
                    u64(bytes, p + 56, le)
                )
            } else {
                longArrayOf(
                    u32(bytes, p + 4, le),
                    u32(bytes, p + 16, le),
                    u32(bytes, p + 20, le),
                    u32(bytes, p + 24, le),
                    u32(bytes, p + 36, le)
                )
            }
        }

        val hints = LinkedHashSet<String>()
        for (i in 0 until shnum) {
            val sec = sectionAt(i) ?: break
            if (sec[0] != 11L) continue // SHT_DYNSYM
            val strSec = sectionAt(sec[3].toInt()) ?: continue
            val symCount = if (sec[4] > 0) {
                (sec[2] / sec[4]).coerceIn(0L, 1_000_000L)
            } else {
                0L
            }
            val symSize = if (is64) 24L else 16L
            val entsize = if (sec[4] >= symSize) sec[4] else symSize
            for (s in 0 until symCount) {
                val symOff = sec[1] + s * entsize
                if (symOff < 0 || symOff + symSize > bytes.size.toLong()) break
                val p = symOff.toInt()
                val nameOff = u32(bytes, p, le)
                val shndx = if (is64) {
                    u16(bytes, p + 6, le)
                } else {
                    u16(bytes, p + 14, le)
                }
                if (shndx != 0 || nameOff <= 0L) continue // defined symbols are not PLT imports
                val strStart = strSec[1] + nameOff
                if (strStart < strSec[1] || strStart >= strSec[1] + strSec[2]) continue
                val name = cString(bytes, strStart.toInt(), (strSec[1] + strSec[2]).toInt())
                if (name in PLT_TERMINATION_SYMS) hints.add(name)
            }
        }
        return hints.sorted()
    }

    private fun cString(bytes: ByteArray, start: Int, limitEnd: Int): String {
        var end = start
        val maxEnd = minOf(bytes.size, limitEnd)
        while (end < maxEnd && bytes[end].toInt() != 0 && end - start < 256) end++
        return String(bytes, start, end - start, Charsets.US_ASCII)
    }

    private fun parseElf(bytes: ByteArray): Elf? {
        if (bytes.size < 52) return null
        if (bytes[0] != 0x7F.toByte() || bytes[1] != 'E'.code.toByte() ||
            bytes[2] != 'L'.code.toByte() || bytes[3] != 'F'.code.toByte()
        ) return null
        val cls = bytes[4].toInt() and 0xFF
        val data = bytes[5].toInt() and 0xFF
        if (cls != 1 && cls != 2) return null
        if (data != 1 && data != 2) return null
        val is64 = cls == 2
        val le = data == 1
        if (is64 && bytes.size < 64) return null

        val machine = u16(bytes, 18, le)
        val phoff = if (is64) u64(bytes, 32, le) else u32(bytes, 28, le)
        val phentsize = if (is64) u16(bytes, 54, le) else u16(bytes, 42, le)
        val phnum = if (is64) u16(bytes, 56, le) else u16(bytes, 44, le)
        val minEnt = if (is64) 56 else 32
        if (phnum !in 0..512 || phentsize < minEnt || phentsize > 128) return null
        if (phoff < 0 || phoff > bytes.size.toLong()) return null

        val segments = ArrayList<Segment>()
        for (i in 0 until phnum) {
            val pLong = phoff + i.toLong() * phentsize
            if (pLong < 0 || pLong + minEnt > bytes.size.toLong()) break
            val p = pLong.toInt()
            if (u32(bytes, p, le) != 1L) continue // PT_LOAD
            val flags: Long
            val pOffset: Long
            val pVaddr: Long
            val pFilesz: Long
            if (is64) {
                flags = u32(bytes, p + 4, le)
                pOffset = u64(bytes, p + 8, le)
                pVaddr = u64(bytes, p + 16, le)
                pFilesz = u64(bytes, p + 32, le)
            } else {
                pOffset = u32(bytes, p + 4, le)
                pVaddr = u32(bytes, p + 8, le)
                pFilesz = u32(bytes, p + 16, le)
                flags = u32(bytes, p + 24, le)
            }
            if (pOffset < 0 || pFilesz <= 0 || pOffset >= bytes.size.toLong()) continue
            val off = pOffset.toInt()
            val size = minOf(pFilesz, (bytes.size - off).toLong()).toInt()
            if (size <= 0) continue
            segments.add(Segment(off, pVaddr, size, (flags and 1L) != 0L))
        }
        if (segments.isEmpty()) return null
        return Elf(is64, le, machine, segments)
    }

    private fun execOffsets(elf: Elf, size: Int, step: Int): List<Int> {
        val out = ArrayList<Int>()
        val exec = elf.segments.filter { it.executable }.sortedBy { it.offset }
        for (seg in exec) {
            val end = minOf(size, seg.offset + seg.fileSize)
            var off = seg.offset
            while (off < end && ((seg.vaddr + (off - seg.offset)) % step.toLong()) != 0L) off++
            while (off + step <= end) {
                out.add(off)
                off += step
            }
        }
        return out
    }

    private fun vaOf(elf: Elf, offset: Int): Long? {
        for (seg in elf.segments) {
            if (offset >= seg.offset && offset < seg.offset + seg.fileSize) {
                return seg.vaddr + (offset - seg.offset)
            }
        }
        return null
    }

    private fun offsetOfVa(elf: Elf, va: Long, executableOnly: Boolean = false): Int? {
        for (seg in elf.segments) {
            if (executableOnly && !seg.executable) continue
            if (va >= seg.vaddr && va < seg.vaddr + seg.fileSize) {
                return (seg.offset + (va - seg.vaddr)).toInt()
            }
        }
        return null
    }

    private fun makeEdit(
        offset: Int,
        size: Int,
        original: Long,
        patched: Long,
        le: Boolean,
        description: String
    ): PlannedEdit {
        val bytes = ByteArray(size)
        for (i in 0 until size) {
            val shift = if (le) 8 * i else 8 * (size - 1 - i)
            bytes[i] = ((patched ushr shift) and 0xFFL).toByte()
        }
        return PlannedEdit(offset, original, patched, size, bytes, description)
    }

    // ---------------------------------------------------------------------
    // AArch64
    // ---------------------------------------------------------------------

    private fun isArm64ControlFlow(instr: Long): Boolean {
        if ((instr and 0xFC000000L) == 0x14000000L) return true // B
        if ((instr and 0xFC000000L) == 0x94000000L) return true // BL
        if ((instr and 0xFE000000L) == 0xD6000000L) return true // BR/BLR/RET
        if ((instr and 0xFF000010L) == 0x54000000L) return true // B.cond
        if ((instr and 0x7E000000L) == 0x34000000L) return true // CBZ/CBNZ
        if ((instr and 0x7E000000L) == 0x36000000L) return true // TBZ/TBNZ
        return false
    }

    private fun isArm64Svc(instr: Long): Boolean =
        (instr and 0xFFE0001FL) == ARM64_SVC

    private fun arm64Edit(
        offset: Int,
        instr: Long,
        imm: Long,
        le: Boolean,
        description: String
    ): PlannedEdit {
        val patched = (instr and 0xFFE0001FL) or ((imm and 0xFFFFL) shl 5)
        return makeEdit(offset, 4, instr, patched, le, description)
    }

    /**
     * Walks back over contiguous instructions from [startIndex] until it finds
     * the nearest MOVZ/MOVK/MOVN writing [targetReg]. Reports a zero-shift MOVZ
     * (LSL #0) through [onMovz] and stops at the nearest writer, a branch/call
     * or another SVC so a constant from an earlier block is never used.
     */
    private fun arm64ScanBack(
        instrs: List<Int>,
        startIndex: Int,
        bytes: ByteArray,
        le: Boolean,
        targetReg: Int,
        maxSteps: Int,
        onMovz: (Int, Long) -> Unit
    ) {
        var j = startIndex
        var steps = 0
        while (j >= 0 && steps < maxSteps) {
            if (instrs[j] + 4 != instrs[j + 1]) break
            val off = instrs[j]
            val instr = u32(bytes, off, le)
            if (isArm64Svc(instr) || isArm64ControlFlow(instr)) break
            val rd = (instr and 0x1FL).toInt()
            val op = instr and 0x7F800000L
            if (rd == targetReg) {
                // Stop at any instruction touching the target register. Only a
                // zero-shift MOVZ is a usable syscall number; other writers
                // (MOVK/MOVN, mov reg, reg, loads) must not be skipped over.
                if (op == ARM64_MOVZ_BASE && ((instr ushr 21) and 0x3L) == 0L) onMovz(off, instr)
                return
            }
            j--
            steps++
        }
    }

    private fun planArm64(
        bytes: ByteArray,
        elf: Elf,
        edits: MutableMap<Int, PlannedEdit>,
        syscallOffsets: MutableList<Int>
    ) {
        val instrs = execOffsets(elf, bytes.size, 4)
        if (instrs.isEmpty()) return

        // Direct syscall: `mov w8/x8, #nr` ... `svc #0`
        for (i in instrs.indices) {
            val off = instrs[i]
            val instr = u32(bytes, off, elf.le)
            if (!isArm64Svc(instr)) continue
            syscallOffsets.add(off)
            arm64ScanBack(instrs, i - 1, bytes, elf.le, 8, 8) { movOff, movInstr ->
                val imm = (movInstr ushr 5) and 0xFFFFL
                val name = ARM64_KILL_NR[imm] ?: return@arm64ScanBack
                val desc = "$name → getpid @ 0x${movOff.toString(16)}"
                edits.putIfAbsent(movOff, arm64Edit(movOff, movInstr, ARM64_GETPID, elf.le, desc))
            }
        }

        // Shared syscall wrapper: `mov w0/x0, #nr` ... `bl wrapper`, where the
        // wrapper itself contains `mov x8, xN` and `svc #0`.
        val wrapperCache = HashMap<Long, Boolean>()
        for (i in instrs.indices) {
            val off = instrs[i]
            val instr = u32(bytes, off, elf.le)
            if ((instr and 0xFC000000L) != 0x94000000L) continue // BL
            var candidate: Pair<Int, Long>? = null
            arm64ScanBack(instrs, i - 1, bytes, elf.le, 0, 6) { movOff, movInstr ->
                val imm = (movInstr ushr 5) and 0xFFFFL
                if (ARM64_KILL_NR.containsKey(imm)) candidate = movOff to movInstr
            }
            val c = candidate ?: continue
            val pcVa = vaOf(elf, off) ?: continue
            val imm26 = instr and 0x03FFFFFFL
            val signed = if ((imm26 and 0x02000000L) != 0L) imm26 - 0x04000000L else imm26
            val targetVa = pcVa + signed * 4
            val isWrapper = wrapperCache.getOrPut(targetVa) {
                arm64WrapperHasSignature(elf, bytes, targetVa)
            }
            if (!isWrapper) continue
            val movOff = c.first
            val movInstr = c.second
            val imm = (movInstr ushr 5) and 0xFFFFL
            val name = ARM64_KILL_NR[imm] ?: continue
            val desc = "wrapper arg $name → getpid @ 0x${movOff.toString(16)}"
            edits.putIfAbsent(movOff, arm64Edit(movOff, movInstr, ARM64_GETPID, elf.le, desc))
        }
    }

    private fun arm64WrapperHasSignature(elf: Elf, bytes: ByteArray, targetVa: Long): Boolean {
        if ((targetVa and 3L) != 0L) return false
        val start = offsetOfVa(elf, targetVa, executableOnly = true) ?: return false
        val end = minOf(bytes.size, start + 0x400)
        var hasSvc = false
        var hasSyscallRegMove = false
        var off = start
        while (off + 4 <= end) {
            val ins = u32(bytes, off, elf.le)
            if (isArm64Svc(ins)) hasSvc = true
            // `mov x8, xN` / `mov w8, wN` (ORR X8/XZR/Xn)
            if ((ins and 0x7FE0FFFFL) == 0x2A0003E8L) hasSyscallRegMove = true
            if (hasSvc && hasSyscallRegMove) return true
            off += 4
        }
        return false
    }

    // ---------------------------------------------------------------------
    // ARM (32-bit)
    // ---------------------------------------------------------------------

    private fun planArm32(
        bytes: ByteArray,
        elf: Elf,
        edits: MutableMap<Int, PlannedEdit>,
        syscallOffsets: MutableList<Int>
    ) {
        // ARM state: `mov r7, #nr` / `movw r7, #nr` ... `svc #0`
        val instrs = execOffsets(elf, bytes.size, 4)
        for (i in instrs.indices) {
            val off = instrs[i]
            val ins = u32(bytes, off, elf.le)
            if ((ins and 0xFFFFFFFFL) != ARM_SVC) continue
            syscallOffsets.add(off)
            var j = i - 1
            var steps = 0
            while (j >= 0 && steps < 6) {
                if (instrs[j] + 4 != instrs[j + 1]) break
                val p = instrs[j]
                val ins2 = u32(bytes, p, elf.le)
                // MOV r7, #imm (no rotate)
                if ((ins2 and 0xFFFFF000L) == 0xE3A07000L) {
                    if ((ins2 and 0xF00L) == 0L) {
                        val imm = ins2 and 0xFFL
                        val name = ARM_KILL_NR[imm]
                        if (name != null) {
                            val patched = (ins2 and 0xFFFFFF00L) or ARM_GETPID
                            val desc = "$name → getpid @ 0x${p.toString(16)}"
                            edits.putIfAbsent(p, makeEdit(p, 4, ins2, patched, elf.le, desc))
                        }
                    }
                    break
                }
                // MOVW r7, #imm16 (imm4 in bits 19..16, imm12 in bits 11..0)
                if ((ins2 and 0xFFF0F000L) == 0xE3007000L) {
                    val imm = ((ins2 ushr 4) and 0xF000L) or (ins2 and 0xFFFL)
                    val name = ARM_KILL_NR[imm]
                    if (name != null) {
                        val patched = (ins2 and 0xFFF0F000L) or
                            ((ARM_GETPID and 0xF000L) shl 4) or
                            (ARM_GETPID and 0xFFFL)
                        val desc = "$name → getpid (movw) @ 0x${p.toString(16)}"
                        edits.putIfAbsent(p, makeEdit(p, 4, ins2, patched, elf.le, desc))
                    }
                    break
                }
                j--
                steps++
            }
        }

        // Thumb state: `movs r7, #imm8` ... `svc #0` (0xDF00)
        val thumb = execOffsets(elf, bytes.size, 2)
        for (i in thumb.indices) {
            val off = thumb[i]
            if (u16(bytes, off, elf.le) != 0xDF00) continue
            syscallOffsets.add(off)
            var j = i - 1
            var steps = 0
            while (j >= 0 && steps < 6) {
                if (thumb[j] + 2 != thumb[j + 1]) break
                val p = thumb[j]
                val h = u16(bytes, p, elf.le)
                // Thumb-2 MOVW r7, #imm16 (32-bit): hw1 = 1111 0i10 0100 imm4,
                // hw2 = 0 imm3 Rd imm8. Required for syscall numbers that do
                // not fit imm8, e.g. ARM tgkill = 268 (movw r7, #268).
                if ((h and 0xFBF0) == 0xF240 && p + 4 <= bytes.size) {
                    val hw2 = u16(bytes, p + 2, elf.le)
                    if (((hw2 ushr 8) and 0xF) == 7) {
                        val imm = (
                            ((h and 0xF) shl 12) or
                                (((h ushr 10) and 1) shl 11) or
                                (((hw2 ushr 12) and 0x7) shl 8) or
                                (hw2 and 0xFF)
                            ).toLong()
                        val name = ARM_KILL_NR[imm]
                        if (name != null) {
                            val getpid = ARM_GETPID.toInt()
                            val newHw1 = (h and 0xFBF0) or
                                ((getpid ushr 12) and 0xF) or
                                (((getpid ushr 11) and 1) shl 10)
                            val newHw2 = (hw2 and 0x0F00) or (getpid and 0xFF)
                            val combined = h.toLong() or (hw2.toLong() shl 16)
                            val patchedCombined = newHw1.toLong() or (newHw2.toLong() shl 16)
                            val desc = "Thumb-2 $name → getpid (movw) @ 0x${p.toString(16)}"
                            edits.putIfAbsent(
                                p,
                                makeEdit(p, 4, combined, patchedCombined, elf.le, desc)
                            )
                        }
                        break
                    }
                }
                if ((h and 0xFF00) == 0x2700) { // movs r7, #imm8
                    val imm = (h and 0xFF).toLong()
                    val name = ARM_KILL_NR[imm]
                    if (name != null) {
                        val patched = ((h and 0xFF00) or ARM_GETPID.toInt()).toLong()
                        val desc = "Thumb $name → getpid @ 0x${p.toString(16)}"
                        edits.putIfAbsent(p, makeEdit(p, 2, h.toLong(), patched, elf.le, desc))
                    }
                    break
                }
                j--
                steps++
            }
        }
    }

    // ---------------------------------------------------------------------
    // x86-64
    // ---------------------------------------------------------------------

    private fun planX86_64(
        bytes: ByteArray,
        elf: Elf,
        edits: MutableMap<Int, PlannedEdit>,
        syscallOffsets: MutableList<Int>
    ) {
        val exec = elf.segments.filter { it.executable }.sortedBy { it.offset }
        for (seg in exec) {
            val end = minOf(bytes.size, seg.offset + seg.fileSize)
            var p = seg.offset
            while (p + 1 < end) {
                val b0 = bytes[p].toInt() and 0xFF
                val b1 = bytes[p + 1].toInt() and 0xFF
                if (b0 != 0x0F || b1 != 0x05) {
                    p++
                    continue
                }
                syscallOffsets.add(p)
                val lower = maxOf(seg.offset, p - 16)
                var q = p - 1
                while (q >= lower) {
                    // mov eax, imm32
                    if (q + 5 <= p && (bytes[q].toInt() and 0xFF) == 0xB8) {
                        val imm = u32(bytes, q + 1, elf.le)
                        val name = X86_64_KILL_NR[imm]
                        if (name != null) {
                            val desc = "$name → getpid @ 0x${(q + 1).toString(16)}"
                            edits.putIfAbsent(
                                q + 1,
                                makeEdit(q + 1, 4, imm, X86_64_GETPID, elf.le, desc)
                            )
                            break
                        }
                    }
                    // push imm8; pop rax (6A xx 58): compact number load
                    // used ahead of syscall wrappers.
                    if (q + 3 <= p && (bytes[q].toInt() and 0xFF) == 0x6A &&
                        (bytes[q + 2].toInt() and 0xFF) == 0x58
                    ) {
                        val imm = (bytes[q + 1].toInt() and 0xFF).toLong()
                        val name = X86_64_KILL_NR[imm]
                        if (name != null) {
                            val desc = "$name → getpid (push/pop) @ 0x${(q + 1).toString(16)}"
                            edits.putIfAbsent(
                                q + 1,
                                makeEdit(q + 1, 1, imm, X86_64_GETPID, elf.le, desc)
                            )
                            break
                        }
                    }
                    // mov rax, sign-extended imm32
                    if (q + 7 <= p && (bytes[q].toInt() and 0xFF) == 0x48 &&
                        (bytes[q + 1].toInt() and 0xFF) == 0xC7 &&
                        (bytes[q + 2].toInt() and 0xFF) == 0xC0
                    ) {
                        val imm = u32(bytes, q + 3, elf.le)
                        val name = X86_64_KILL_NR[imm]
                        if (name != null) {
                            val desc = "$name → getpid @ 0x${(q + 3).toString(16)}"
                            edits.putIfAbsent(
                                q + 3,
                                makeEdit(q + 3, 4, imm, X86_64_GETPID, elf.le, desc)
                            )
                            break
                        }
                    }
                    q--
                }
                p += 2
            }
        }
    }

    // ---------------------------------------------------------------------
    // x86 (32-bit): int 0x80 with the syscall number in eax (mov eax, imm32)
    // ---------------------------------------------------------------------

    private fun planX86(
        bytes: ByteArray,
        elf: Elf,
        edits: MutableMap<Int, PlannedEdit>,
        syscallOffsets: MutableList<Int>
    ) {
        val exec = elf.segments.filter { it.executable }.sortedBy { it.offset }
        for (seg in exec) {
            val end = minOf(bytes.size, seg.offset + seg.fileSize)
            var p = seg.offset
            while (p + 1 < end) {
                val b0 = bytes[p].toInt() and 0xFF
                val b1 = bytes[p + 1].toInt() and 0xFF
                if (b0 != 0xCD || b1 != 0x80) {
                    p++
                    continue
                }
                syscallOffsets.add(p)
                val lower = maxOf(seg.offset, p - 16)
                var q = p - 1
                while (q >= lower) {
                    // push imm8; pop eax (6A xx 58)
                    if (q + 3 <= p && (bytes[q].toInt() and 0xFF) == 0x6A &&
                        (bytes[q + 2].toInt() and 0xFF) == 0x58
                    ) {
                        val imm = (bytes[q + 1].toInt() and 0xFF).toLong()
                        val name = X86_KILL_NR[imm]
                        if (name != null) {
                            val desc = "$name → getpid (push/pop) @ 0x${(q + 1).toString(16)}"
                            edits.putIfAbsent(
                                q + 1,
                                makeEdit(q + 1, 1, imm, X86_GETPID, elf.le, desc)
                            )
                            break
                        }
                    }
                    // mov eax, imm32
                    if (q + 5 <= p && (bytes[q].toInt() and 0xFF) == 0xB8) {
                        val imm = u32(bytes, q + 1, elf.le)
                        val name = X86_KILL_NR[imm]
                        if (name != null) {
                            val desc = "$name → getpid @ 0x${(q + 1).toString(16)}"
                            edits.putIfAbsent(
                                q + 1,
                                makeEdit(q + 1, 4, imm, X86_GETPID, elf.le, desc)
                            )
                            break
                        }
                    }
                    q--
                }
                p += 2
            }
        }
    }

    // ---------------------------------------------------------------------
    // Byte helpers
    // ---------------------------------------------------------------------

    private fun findMarkers(bytes: ByteArray): List<String> =
        MARKERS.filter { indexOfAscii(bytes, it) >= 0 }

    private fun indexOfAscii(data: ByteArray, text: String): Int {
        val needle = text.toByteArray(Charsets.US_ASCII)
        if (needle.isEmpty() || needle.size > data.size) return -1
        outer@ for (i in 0..data.size - needle.size) {
            for (j in needle.indices) {
                if (data[i + j] != needle[j]) continue@outer
            }
            return i
        }
        return -1
    }

    private fun u16(bytes: ByteArray, off: Int, le: Boolean): Int {
        if (off < 0 || off + 2 > bytes.size) return 0
        val a = bytes[off].toInt() and 0xFF
        val b = bytes[off + 1].toInt() and 0xFF
        return if (le) a or (b shl 8) else (a shl 8) or b
    }

    private fun u32(bytes: ByteArray, off: Int, le: Boolean): Long {
        if (off < 0 || off + 4 > bytes.size) return 0L
        val b0 = bytes[off].toLong() and 0xFFL
        val b1 = bytes[off + 1].toLong() and 0xFFL
        val b2 = bytes[off + 2].toLong() and 0xFFL
        val b3 = bytes[off + 3].toLong() and 0xFFL
        return if (le) {
            b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)
        } else {
            (b0 shl 24) or (b1 shl 16) or (b2 shl 8) or b3
        }
    }

    private fun u64(bytes: ByteArray, off: Int, le: Boolean): Long {
        if (off < 0 || off + 8 > bytes.size) return 0L
        var value = 0L
        for (i in 0 until 8) {
            val b = bytes[off + if (le) i else 7 - i].toLong() and 0xFFL
            value = value or (b shl (8 * i))
        }
        return value
    }
}
