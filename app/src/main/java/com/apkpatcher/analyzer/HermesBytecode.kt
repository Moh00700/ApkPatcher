package com.apkpatcher.analyzer

/**
 * Read-only parser for Hermes JavaScript bytecode (HBC).
 *
 * Layout follows Meta's BytecodeFileFormat.h:
 *  - 128-byte file header (magic, version, table counts and offsets)
 *  - function headers (16 bytes through HBC 96, 12 bytes from HBC 97)
 *  - string-kind run-length table
 *  - identifier hashes
 *  - small string table entries
 *  - overflow string table entries
 *  - string storage bytes
 *
 * Only the file header and string table are decoded. No bytecode is executed
 * or rewritten here. Every offset and length is bounds-checked so a malformed
 * or truncated bundle cannot crash the scanner.
 */
object HermesBytecode {
    /** Patch-engine value for walker-verified in-place Hermes patches. */
    const val PATCH_ENGINE = "hermes"

    const val MAGIC = 0x1F1903C103BC1FC6L
    val DELTA_MAGIC: Long = MAGIC.inv()
    const val HEADER_SIZE = 128

    private const val MAX_STRINGS = 200_000
    private const val MAX_FUNCTIONS = 200_000
    private const val MAX_STRING_BYTES = 8_192
    private const val MAX_TOTAL_CHARS = 8_000_000
    private const val MAX_PROXIMITY_FUNCTION_SIZE = 64 * 1024
    private const val MAX_PROXIMITY_SCANS = 48

    data class Header(
        val version: Int,
        val fileLength: Int,
        val globalCodeIndex: Int,
        val functionCount: Int,
        val stringKindCount: Int,
        val identifierCount: Int,
        val stringCount: Int,
        val overflowStringCount: Int,
        val stringStorageSize: Int,
        val debugInfoOffset: Int,
        val options: Int,
        val segmentId: Int,
        val layoutClass: String,
        val functionHeaderSize: Int,
        val delta: Boolean,
        val hasDebugInfo: Boolean
    )

    data class Entry(
        val id: Int,
        val value: String,
        val isUtf16: Boolean,
        val isIdentifier: Boolean,
        /** Absolute byte offset of this string's data in the HBC file. */
        val storageOffset: Int,
        val byteLength: Int,
        val truncated: Boolean
    )

    /**
     * Bytecode range of one function, decoded from its small function header
     * (word1 bits 0-24 = file offset, word2 bits 0-14 = size in bytes).
     * Overflowed headers (bit 5 of the flags byte, HBC <= 96) are skipped because
     * their bytecode range lives in a separate large header.
     */
    data class FunctionInfo(
        val index: Int,
        val bytecodeOffset: Int,
        val bytecodeSize: Int,
        /** String id of the function name (word2 bits 15-31). */
        val nameStringId: Int
    )

    data class Bundle(
        val header: Header,
        val strings: List<Entry>,
        val truncated: Boolean,
        val stringTableOffset: Int,
        val stringStorageOffset: Int,
        val functions: List<FunctionInfo> = emptyList()
    )

    /** Result of an in-place LoadConstFalse flip: patched bytes, or null plus the reason. */
    data class HermesPatchResult(
        val bytes: ByteArray?,
        val detail: String
    )

    /** A function whose bytecode contains a string id operand, with its range and hit count. */
    data class StringXref(
        val functionIndex: Int,
        val functionOffset: Int,
        val functionSize: Int,
        val firstHitOffset: Int,
        val hitCount: Int
    )

    /**
     * Caller-site proximity heuristic candidate: a function near a gate
     * string's xref function that still has a walker-verified gate plan.
     * Proximity is only a hint; the plan itself is walker-verified.
     */
    data class NearbyGate(
        val functionIndex: Int,
        val anchorFunctionIndex: Int,
        val indexDistance: Int,
        val plan: GatePatchPlan
    )

    private data class Layout(
        val name: String,
        val functionHeaderSize: Int,
        val debugOffset: Int,
        val optionsOffset: Int,
        val segmentOffset: Int?
    )

    fun looksLike(bytes: ByteArray): Boolean = looksLike(bytes, bytes.size)

    fun looksLike(head: ByteArray, length: Int): Boolean {
        if (length < 8 || head.size < 8) return false
        val magic = readLong(head)
        return magic == MAGIC || magic == DELTA_MAGIC
    }

    fun parseHeader(bytes: ByteArray): Header? {
        if (bytes.size < HEADER_SIZE) return null
        val magic = readLong(bytes)
        if (magic != MAGIC && magic != DELTA_MAGIC) return null
        val delta = magic == DELTA_MAGIC

        val version = u32(bytes, 8)
        if (version <= 0L || version > 1_000L) return null
        val fileLength = u32(bytes, 32)
        val globalCodeIndex = u32(bytes, 36)
        val functionCount = u32(bytes, 40)
        val stringKindCount = u32(bytes, 44)
        val identifierCount = u32(bytes, 48)
        val stringCount = u32(bytes, 52)
        val overflowStringCount = u32(bytes, 56)
        val stringStorageSize = u32(bytes, 60)

        if (fileLength < HEADER_SIZE.toLong() || fileLength > 2_000_000_000L) return null
        if (functionCount > 2_000_000L) return null
        if (stringCount > 5_000_000L) return null
        if (stringKindCount > 100_000L) return null
        if (identifierCount > stringCount) return null
        if (overflowStringCount > stringCount) return null
        if (stringStorageSize > 1_000_000_000L) return null
        if (globalCodeIndex > functionCount) return null

        val layout = layoutFor(bytes, version.toInt(), fileLength)
        val debugInfoOffset = u32(bytes, layout.debugOffset)
        val options = u8(bytes, layout.optionsOffset)
        val segmentId = layout.segmentOffset?.let { u32(bytes, it) } ?: 0L
        if (debugInfoOffset > fileLength && debugInfoOffset != 0xFFFFFFFFL) return null

        return Header(
            version = version.toInt(),
            fileLength = fileLength.toInt(),
            globalCodeIndex = globalCodeIndex.toInt(),
            functionCount = functionCount.toInt(),
            stringKindCount = stringKindCount.toInt(),
            identifierCount = identifierCount.toInt(),
            stringCount = stringCount.toInt(),
            overflowStringCount = overflowStringCount.toInt(),
            stringStorageSize = stringStorageSize.toInt(),
            debugInfoOffset = debugInfoOffset.toInt(),
            options = options,
            segmentId = segmentId.toInt(),
            layoutClass = layout.name,
            functionHeaderSize = layout.functionHeaderSize,
            delta = delta,
            hasDebugInfo = debugInfoOffset > 0L &&
                debugInfoOffset != 0xFFFFFFFFL &&
                debugInfoOffset < fileLength
        )
    }

    fun parse(bytes: ByteArray): Bundle? {
        val header = parseHeader(bytes) ?: return null
        if (header.delta) return null

        val total = bytes.size.toLong()
        val functionBytes = header.functionCount.toLong() * header.functionHeaderSize
        val kindsOffset = HEADER_SIZE.toLong() + functionBytes
        val hashesOffset = kindsOffset + header.stringKindCount.toLong() * 4L
        val smallTableOffset = hashesOffset + header.identifierCount.toLong() * 4L
        val overflowOffset = smallTableOffset + header.stringCount.toLong() * 4L
        val storageOffset = overflowOffset + header.overflowStringCount.toLong() * 8L
        if (kindsOffset < 0 || hashesOffset < 0 || smallTableOffset < 0 ||
            overflowOffset < 0 || storageOffset < 0
        ) return null
        if (smallTableOffset > total || overflowOffset > total || storageOffset > total) {
            return null
        }
        if (kindsOffset > total || hashesOffset > total) return null

        val kinds = ArrayList<Pair<Boolean, Int>>()
        var kindTotal = 0L
        var kindsValid = header.stringKindCount > 0 && header.stringCount > 0
        if (header.stringKindCount > 0) {
            for (i in 0 until header.stringKindCount) {
                val datum = u32(bytes, (kindsOffset + i * 4L).toInt())
                val isIdentifier = (datum ushr 31) != 0L
                val count = (datum and 0x7FFFFFFFL).toInt()
                if (count <= 0) {
                    kindsValid = false
                    break
                }
                kinds.add(isIdentifier to count)
                kindTotal += count
                if (kindTotal > header.stringCount.toLong()) {
                    kindsValid = false
                    break
                }
            }
        }
        if (kindTotal != header.stringCount.toLong()) kindsValid = false
        if (header.stringCount == 0) kindsValid = true

        val storageSize = header.stringStorageSize.toLong()
        val availableStorage = minOf(storageSize, maxOf(0L, total - storageOffset))
        var truncated = storageOffset + storageSize > total
        val strings = ArrayList<Entry>(minOf(header.stringCount, 8_192))
        val limit = minOf(header.stringCount, MAX_STRINGS)
        var runIndex = 0
        var runLeft = if (kindsValid && kinds.isNotEmpty()) kinds[0].second else 0
        var runKind = if (kindsValid && kinds.isNotEmpty()) kinds[0].first else false
        var totalChars = 0L

        for (id in 0 until limit) {
            val isIdentifier = if (kindsValid) {
                while (runLeft <= 0 && runIndex + 1 < kinds.size) {
                    runIndex++
                    runKind = kinds[runIndex].first
                    runLeft = kinds[runIndex].second
                }
                if (runLeft <= 0) {
                    false
                } else {
                    runLeft--
                    runKind
                }
            } else {
                id >= header.stringCount - header.identifierCount
            }

            val small = u32(bytes, (smallTableOffset + id * 4L).toInt())
            val utf16 = (small and 1L) != 0L
            var strOffset = ((small ushr 1) and 0x7FFFFFL).toInt()
            var chars = ((small ushr 24) and 0xFFL).toInt()
            if (chars == 0xFF) {
                val overflowIndex = strOffset
                if (overflowIndex < 0 || overflowIndex >= header.overflowStringCount) continue
                val overflowPos = (overflowOffset + overflowIndex * 8L).toInt()
                val offVal = u32(bytes, overflowPos)
                val lenVal = u32(bytes, overflowPos + 4)
                if (offVal > Int.MAX_VALUE.toLong() || lenVal > Int.MAX_VALUE.toLong()) continue
                strOffset = offVal.toInt()
                chars = lenVal.toInt()
            }
            if (strOffset < 0 || chars < 0 || strOffset > availableStorage) continue

            val bytesPerChar = if (utf16) 2L else 1L
            val fullByteLen = chars.toLong() * bytesPerChar
            if (fullByteLen > Int.MAX_VALUE.toLong()) continue
            var byteLen = fullByteLen.toInt()
            if (byteLen <= 0) continue
            var entryTruncated = false
            val endOffset = strOffset.toLong() + fullByteLen
            if (endOffset > storageSize || endOffset > availableStorage) {
                val available = minOf(storageSize, availableStorage) - strOffset.toLong()
                if (available <= 0L) {
                    truncated = true
                    continue
                }
                var clamped = available.toInt()
                if (utf16 && clamped % 2 != 0) clamped--
                if (clamped <= 0) {
                    truncated = true
                    continue
                }
                byteLen = minOf(byteLen, clamped)
                entryTruncated = true
                truncated = true
            }
            if (byteLen > MAX_STRING_BYTES) {
                truncated = true
                continue
            }

            val absoluteOffset = storageOffset + strOffset.toLong()
            if (absoluteOffset < 0L || absoluteOffset + byteLen > total) {
                truncated = true
                continue
            }
            val value = if (utf16) {
                decodeUtf16(bytes, absoluteOffset.toInt(), byteLen / 2)
            } else {
                String(bytes, absoluteOffset.toInt(), byteLen, Charsets.UTF_8)
            }
            if (totalChars + value.length > MAX_TOTAL_CHARS) {
                truncated = true
                break
            }
            totalChars += value.length
            if (value.isNotEmpty()) {
                strings.add(
                    Entry(
                        id = id,
                        value = value,
                        isUtf16 = utf16,
                        isIdentifier = isIdentifier,
                        storageOffset = absoluteOffset.toInt(),
                        byteLength = byteLen,
                        truncated = entryTruncated
                    )
                )
            }
        }
        if (limit < header.stringCount) truncated = true

        val functions = parseFunctions(bytes, header, storageOffset)

        return Bundle(
            header = header,
            strings = strings,
            truncated = truncated,
            stringTableOffset = smallTableOffset.toInt(),
            stringStorageOffset = storageOffset.toInt(),
            functions = functions
        )
    }

    /**
     * Decodes small function headers into bytecode ranges. Headers whose range
     * falls outside the file, overlaps the header/table region, or is marked
     * overflowed are skipped rather than guessed.
     */
    private fun parseFunctions(
        bytes: ByteArray,
        header: Header,
        storageOffset: Long
    ): List<FunctionInfo> {
        val total = bytes.size.toLong()
        val limit = minOf(header.functionCount, MAX_FUNCTIONS)
        val functions = ArrayList<FunctionInfo>(minOf(limit, 8192))
        for (index in 0 until limit) {
            val pos = HEADER_SIZE.toLong() + index.toLong() * header.functionHeaderSize
            if (pos < 0 || pos + 8 > total) break
            val p = pos.toInt()
            val word1 = u32(bytes, p)
            val word2 = u32(bytes, p + 4)
            val bytecodeOffset = (word1 and 0x1FFFFFFL).toInt()
            val bytecodeSize = (word2 and 0x7FFFL).toInt()
            val nameStringId = ((word2 ushr 15) and 0x1FFFFL).toInt()
            if (bytecodeOffset <= 0 || bytecodeSize <= 0) continue
            if (bytecodeOffset < HEADER_SIZE) continue
            if (bytecodeOffset.toLong() < storageOffset) continue
            if (bytecodeOffset.toLong() + bytecodeSize.toLong() > total) continue
            // The flags byte is the last byte of the small header in every
            // layout: p+15 for 16-byte headers (HBC <= 96) and p+11 for
            // 12-byte headers (HBC 97+). Bit 5 is `overflowed`; an overflowed
            // small header stores a large-header offset in place of the
            // bytecode offset/size fields, so its first two words must never
            // be read as a bytecode range.
            val flagPos = p + header.functionHeaderSize - 1
            if (flagPos in bytes.indices) {
                val flags = u8(bytes, flagPos)
                if ((flags shr 5 and 1) == 1) continue
            }
            functions.add(FunctionInfo(index, bytecodeOffset, bytecodeSize, nameStringId))
        }
        return functions
    }

    /**
     * Finds candidate functions whose bytecode contains a string id as a 32-bit
     * little-endian operand (the *Long instruction forms). This is a byte-pattern
     * scan, not a disassembly: 16-bit operand forms are missed and coincidental
     * byte sequences can match, so results are ranked hints for where to look in
     * HASM, never proof of a reference. Functions are ranked by hit count.
     */
    fun findStringXrefs(
        bytes: ByteArray,
        bundle: Bundle,
        stringIds: Set<Int>,
        maxResults: Int = 5,
        isActive: () -> Boolean = { true }
    ): Map<Int, List<Int>> =
        findStringXrefDetails(bytes, bundle, stringIds, maxResults, isActive)
            .mapValues { entry -> entry.value.map { it.functionIndex } }

    /**
     * Same byte-pattern scan as [findStringXrefs], but keeps the function
     * bytecode range and the first operand offset so the evidence can point at
     * the exact location in a HASM disassembly. Operand width/instruction
     * boundaries are still not decoded here; verify in the disassembler.
     */
    fun findStringXrefDetails(
        bytes: ByteArray,
        bundle: Bundle,
        stringIds: Set<Int>,
        maxResults: Int = 5,
        isActive: () -> Boolean = { true }
    ): Map<Int, List<StringXref>> = scanStringXrefs(bytes, bundle, stringIds, maxResults, width = 4, isActive = isActive)

    /**
     * Finds candidate functions whose bytecode contains a string id as a
     * 16-bit little-endian operand (the GetById-style forms). Weaker evidence
     * than the 32-bit scan — a u16 value inside any operand or immediate can
     * coincidental-match — so these are ranked hints only, never proof.
     */
    fun findStringXrefDetails16(
        bytes: ByteArray,
        bundle: Bundle,
        stringIds: Set<Int>,
        maxResults: Int = 5,
        isActive: () -> Boolean = { true }
    ): Map<Int, List<StringXref>> = scanStringXrefs(bytes, bundle, stringIds, maxResults, width = 2, isActive = isActive)

    fun findStringXrefs16(
        bytes: ByteArray,
        bundle: Bundle,
        stringIds: Set<Int>,
        maxResults: Int = 5,
        isActive: () -> Boolean = { true }
    ): Map<Int, List<Int>> =
        findStringXrefDetails16(bytes, bundle, stringIds, maxResults, isActive)
            .mapValues { entry -> entry.value.map { it.functionIndex } }

    /**
     * Caller-site proximity heuristic. A gate string often lives in a helper
     * or accessor function that is not itself a safe LoadConstFalse gate
     * (e.g. `return user.isPremium`), while the patchable boolean gate sits
     * in a neighbouring function that references it (a caller/component).
     *
     * Walks the function table outwards from [anchorFunctionIndices] (the
     * direct string-xref candidates), examines functions within [maxDistance]
     * table positions, and returns up to [maxResults] that still have a
     * walker-verified [gatePatchPlan], ranked by nearest table position and
     * then lowest function index. This is a heuristic hint only: the caller
     * relationship is not decoded, so surfaced candidates must be verified
     * in a disassembly; only the LoadConstFalse plan itself is verified.
     */
    fun findNearbyGateCandidates(
        bytes: ByteArray,
        bundle: Bundle,
        anchorFunctionIndices: Collection<Int>,
        maxDistance: Int = 4,
        maxResults: Int = 4,
        isActive: () -> Boolean = { true }
    ): List<NearbyGate> {
        if (anchorFunctionIndices.isEmpty() || bundle.functions.isEmpty() ||
            maxDistance <= 0 || maxResults <= 0
        ) {
            return emptyList()
        }
        val anchorSet = anchorFunctionIndices.toHashSet()
        val positionByIndex = HashMap<Int, Int>(bundle.functions.size * 2)
        bundle.functions.forEachIndexed { position, fn -> positionByIndex[fn.index] = position }
        val anchors = anchorFunctionIndices
            .mapNotNull { index -> positionByIndex[index]?.let { index to it } }
            .distinctBy { it.first }
        if (anchors.isEmpty()) return emptyList()

        val nearest = HashMap<Int, Pair<Int, Int>>() // functionIndex -> (distance, anchorIndex)
        for ((anchorIndex, anchorPos) in anchors) {
            for (distance in 1..maxDistance) {
                val before = anchorPos - distance
                val after = anchorPos + distance
                for (pos in intArrayOf(before, after)) {
                    if (pos !in bundle.functions.indices) continue
                    val fn = bundle.functions[pos]
                    if (fn.index in anchorSet) continue
                    val previous = nearest[fn.index]
                    if (previous == null ||
                        distance < previous.first ||
                        (distance == previous.first && anchorIndex < previous.second)
                    ) {
                        nearest[fn.index] = distance to anchorIndex
                    }
                }
            }
        }
        if (nearest.isEmpty()) return emptyList()

        val ordered = nearest.entries.sortedWith(
            compareBy<Map.Entry<Int, Pair<Int, Int>>> { it.value.first }
                .thenBy { it.key }
                .thenBy { it.value.second }
        )
        val results = ArrayList<NearbyGate>(minOf(maxResults, ordered.size))
        var scans = 0
        for ((functionIndex, anchorInfo) in ordered) {
            if (!isActive()) break
            if (results.size >= maxResults || scans >= MAX_PROXIMITY_SCANS) break
            val position = positionByIndex[functionIndex] ?: continue
            val fn = bundle.functions[position]
            if (fn.bytecodeSize > MAX_PROXIMITY_FUNCTION_SIZE) continue
            scans++
            val plan = gatePatchPlan(bytes, bundle, functionIndex) ?: continue
            results.add(
                NearbyGate(
                    functionIndex = functionIndex,
                    anchorFunctionIndex = anchorInfo.second,
                    indexDistance = anchorInfo.first,
                    plan = plan
                )
            )
        }
        return results
    }

    private fun scanStringXrefs(
        bytes: ByteArray,
        bundle: Bundle,
        stringIds: Set<Int>,
        maxResults: Int,
        width: Int,
        isActive: () -> Boolean = { true }
    ): Map<Int, List<StringXref>> {
        if (stringIds.isEmpty() || bundle.functions.isEmpty() || maxResults <= 0) {
            return emptyMap()
        }
        val counts = HashMap<Int, HashMap<Int, StringXref>>()
        val total = bytes.size
        for (fn in bundle.functions) {
            if (!isActive()) break
            val start = fn.bytecodeOffset
            val end = minOf(total.toLong(), start.toLong() + fn.bytecodeSize.toLong()).toInt()
            if (start < 0 || end - start < width) continue
            // When the walker succeeds for this function, only hits landing
            // inside an instruction (operand position, not on an opcode
            // boundary) count — coincidental byte patterns at boundaries and
            // in opcode/immediate bytes of other instructions are filtered.
            // No table / failed walk falls back to the unfiltered scan.
            val ranges = instructionRanges(bytes, bundle, fn.index)
            // Operand-offset lookup for this function (O(1) per hit test
            // instead of scanning every range for every byte offset).
            val operandOffsets: BooleanArray? = ranges?.let { rs ->
                BooleanArray(end - start).also { marks ->
                    for (r in rs) {
                        var o = maxOf(r.first + 1, start)
                        val last = minOf(r.last, end - 1)
                        while (o <= last) {
                            marks[o - start] = true
                            o++
                        }
                    }
                }
            }
            var local: HashMap<Int, StringXref>? = null
            var p = start
            while (p + width <= end) {
                val value = if (width == 4) u32(bytes, p).toInt() else u16(bytes, p).toInt()
                val boundaryOk = operandOffsets == null || operandOffsets[p - start]
                if (value in stringIds && boundaryOk) {
                    if (local == null) local = HashMap()
                    val previous = local[value]
                    local[value] = if (previous == null) {
                        StringXref(
                            functionIndex = fn.index,
                            functionOffset = fn.bytecodeOffset,
                            functionSize = fn.bytecodeSize,
                            firstHitOffset = p,
                            hitCount = 1
                        )
                    } else {
                        previous.copy(hitCount = previous.hitCount + 1)
                    }
                }
                p++
            }
            val found = local ?: continue
            for ((stringId, xref) in found) {
                counts.getOrPut(stringId) { HashMap() }[fn.index] = xref
            }
        }
        val result = HashMap<Int, List<StringXref>>()
        for ((stringId, perFunction) in counts) {
            val ranked = perFunction.values
                .sortedWith(
                    compareByDescending<StringXref> { it.hitCount }
                        .thenBy { it.functionIndex }
                )
                .take(maxResults)
            if (ranked.isNotEmpty()) result[stringId] = ranked
        }
        return result
    }

    /**
     * Walks one function's instruction stream using the per-version opcode
     * size table and returns the absolute offsets of every LoadConstFalse
     * instruction found at a verified instruction boundary. Returns an empty
     * list when the version has no table, the function index is unknown, an
     * unknown opcode is met, or the walk does not land exactly on the
     * function end — all cases where boundary tracking is unreliable.
     */
    /**
     * Instruction ranges of one function, walked with the per-version opcode
     * size table. Returns null when the version has no table, the function is
     * unknown, an unknown opcode is met, or the walk does not land exactly on
     * the function end — all cases where boundary tracking is unreliable and
     * callers must fall back to unfiltered byte scanning.
     */
    internal fun instructionRanges(bytes: ByteArray, bundle: Bundle, functionIndex: Int): List<IntRange>? {
        val sizes = HermesOpcodeTables.SIZES[bundle.header.version] ?: return null
        // Functions are parsed in index order; binary search with a linear
        // fallback keeps this O(log n) without assuming it blindly.
        val foundIndex = bundle.functions.binarySearchBy(functionIndex) { it.index }
        val fn = if (foundIndex >= 0) {
            bundle.functions[foundIndex]
        } else {
            bundle.functions.firstOrNull { it.index == functionIndex }
        } ?: return null
        val end = fn.bytecodeOffset + fn.bytecodeSize
        if (fn.bytecodeOffset < 0 || end > bytes.size) return null
        val ranges = ArrayList<IntRange>()
        var pos = fn.bytecodeOffset
        while (pos < end) {
            val opcode = bytes[pos].toInt() and 0xFF
            val size = if (opcode < sizes.size) sizes[opcode] else 0
            if (size <= 0) return null
            ranges.add(pos..pos + size - 1)
            pos += size
        }
        return if (pos == end) ranges else null
    }

    fun findLoadConstFalseSites(bytes: ByteArray, bundle: Bundle, functionIndex: Int): List<Int> {
        val falseOpcode = HermesOpcodeTables.LOAD_CONST_FALSE[bundle.header.version] ?: return emptyList()
        val ranges = instructionRanges(bytes, bundle, functionIndex) ?: return emptyList()
        return ranges.map { it.first }.filter { (bytes[it].toInt() and 0xFF) == falseOpcode }
    }

    /** How a Hermes gate function can be auto-patched. */
    enum class GatePatchMode { SINGLE, MULTI, BODY_REPLACE, JUMP_FLIP }

    /** Walker-verified patch plan for one candidate gate function. */
    data class GatePatchPlan(
        val mode: GatePatchMode,
        val sites: List<Int>,
        val functionOffset: Int,
        val functionSize: Int
    )

    /**
     * Decides how (or whether) one function can be auto-patched:
     * - BODY_REPLACE: pure getter shape (only Mov/LoadConstTrue/
     *   LoadConstFalse/Ret instructions) — the whole body is replaced
     *   with LoadConstTrue;Ret, so any number of false sites is safe.
     * - BODY_REPLACE (xref getter): no LoadConstFalse at all, but the
     *   pure getter shape loads a premium-named property/string via a
     *   16/32-bit string-id operand (GetByIdShort/GetById/GetByIdLong/
     *   LoadConstString/LoadConstStringLongIndex) — most RN apps have
     *   < 65,536 strings, so the short forms carry the gate. Same
     *   whole-body replacement.
     * - JUMP_FLIP: a conditional jump (JmpFalse/JmpTrue/Long forms) whose
     *   register was just loaded with LoadConstFalse, guarding a locked
     *   block that returns false — flipping the jump opcode constant-folds
     *   the branch to the feature side.
     * - SINGLE: exactly one LoadConstFalse in any walker-valid function.
     * - MULTI: pure getter shape without a Ret opcode for this version —
     *   every LoadConstFalse site is flipped in place.
     * Returns null for anything else (manual HASM patching only).
     */
    fun gatePatchPlan(bytes: ByteArray, bundle: Bundle, functionIndex: Int): GatePatchPlan? {
        val version = bundle.header.version
        val sizes = HermesOpcodeTables.SIZES[version] ?: return null
        val falseOpcode = HermesOpcodeTables.LOAD_CONST_FALSE[version] ?: return null
        val trueOpcode = HermesOpcodeTables.LOAD_CONST_TRUE[version] ?: return null
        if (falseOpcode !in sizes.indices || trueOpcode !in sizes.indices ||
            sizes[falseOpcode] != 2 || sizes[trueOpcode] != 2
        ) {
            return null
        }
        val ranges = instructionRanges(bytes, bundle, functionIndex) ?: return null
        val fn = bundle.functions.firstOrNull { it.index == functionIndex } ?: return null
        val sites = ranges.map { it.first }
            .filter { (bytes[it].toInt() and 0xFF) == falseOpcode }
        val movOpcode = HermesOpcodeTables.MOV[version]
        val retOpcode = HermesOpcodeTables.RET[version]
        if (sites.isEmpty()) {
            return xrefGetterPlan(bytes, bundle, version, ranges, fn)
        }
        val getterOpcodes = HashSet<Int>()
        getterOpcodes.add(falseOpcode)
        getterOpcodes.add(trueOpcode)
        if (movOpcode != null) getterOpcodes.add(movOpcode)
        if (retOpcode != null) getterOpcodes.add(retOpcode)
        val isGetter = ranges.all { (bytes[it.first].toInt() and 0xFF) in getterOpcodes }
        if (isGetter && retOpcode != null && fn.bytecodeSize >= 4) {
            return GatePatchPlan(GatePatchMode.BODY_REPLACE, sites, fn.bytecodeOffset, fn.bytecodeSize)
        }
        jumpFlipPlan(bytes, bundle, version, ranges, fn)?.let { return it }
        val mode = when {
            sites.size == 1 -> GatePatchMode.SINGLE
            isGetter -> GatePatchMode.MULTI
            else -> return null
        }
        return GatePatchPlan(mode, sites, fn.bytecodeOffset, fn.bytecodeSize)
    }

    /** Premium property/string names a 16/32-bit string-id xref may carry. */
    private val PREMIUM_XREF_NAME = Regex(
        "(?i)\\b(is_?premium|is_?pro|is_?vip|is_?subscribed|is_?purchased|is_?paid|" +
            "is_?entitled|has_?premium|has_?subscription|premium_?user|pro_?user|vip_?user)\\b"
    )

    /**
     * BODY_REPLACE plan for a pure getter whose value comes from a
     * string-id xref (GetByIdShort/GetById/GetByIdLong/LoadConstString/
     * LoadConstStringLongIndex) to a premium-named string, with no
     * LoadConstFalse anywhere. The whole body is replaced, so the xref
     * operand width (8/16/32-bit) does not matter for the rewrite itself;
     * it only has to be walker-verified here.
     */
    private fun xrefGetterPlan(
        bytes: ByteArray,
        bundle: Bundle,
        version: Int,
        ranges: List<IntRange>,
        fn: FunctionInfo
    ): GatePatchPlan? {
        val retOpcode = HermesOpcodeTables.RET[version] ?: return null
        if (fn.bytecodeSize < 4) return null
        // opcode -> (string-id operand offset, width in bytes)
        val specs = listOfNotNull(
            HermesOpcodeTables.GET_BY_ID_SHORT[version]?.let { it to (4 to 1) },
            HermesOpcodeTables.GET_BY_ID[version]?.let { it to (4 to 2) },
            HermesOpcodeTables.GET_BY_ID_LONG[version]?.let { it to (4 to 4) },
            HermesOpcodeTables.LOAD_CONST_STRING[version]?.let { it to (2 to 2) },
            HermesOpcodeTables.LOAD_CONST_STRING_LONG_INDEX[version]?.let { it to (2 to 4) }
        ).toMap()
        if (specs.isEmpty()) return null
        val movOpcode = HermesOpcodeTables.MOV[version]
        val trueOpcode = HermesOpcodeTables.LOAD_CONST_TRUE[version]
        val falseOpcode = HermesOpcodeTables.LOAD_CONST_FALSE[version]
        val getterOpcodes = HashSet<Int>(specs.keys)
        if (movOpcode != null) getterOpcodes.add(movOpcode)
        if (trueOpcode != null) getterOpcodes.add(trueOpcode)
        if (falseOpcode != null) getterOpcodes.add(falseOpcode)
        getterOpcodes.add(retOpcode)
        if (!ranges.all { (bytes[it.first].toInt() and 0xFF) in getterOpcodes }) return null

        val xrefSites = ArrayList<Int>()
        for (range in ranges) {
            val opcode = bytes[range.first].toInt() and 0xFF
            val (idOffset, idSize) = specs[opcode] ?: continue
            val idPos = range.first + idOffset
            if (idPos + idSize > range.last + 1 || idPos + idSize > bytes.size) continue
            val stringId = when (idSize) {
                1 -> bytes[idPos].toInt() and 0xFF
                2 -> u16(bytes, idPos).toInt()
                else -> u32(bytes, idPos).toInt()
            }
            val value = bundle.strings.firstOrNull { it.id == stringId }?.value ?: continue
            if (PREMIUM_XREF_NAME.containsMatchIn(value)) xrefSites.add(range.first)
        }
        if (xrefSites.isEmpty()) return null
        return GatePatchPlan(GatePatchMode.BODY_REPLACE, xrefSites, fn.bytecodeOffset, fn.bytecodeSize)
    }

    /**
     * JUMP_FLIP plan: a conditional jump whose register was *just* loaded
     * with LoadConstFalse (adjacent instruction, so the value at the jump
     * is provably that constant), where exactly one side — jump target or
     * fallthrough — is a locked block (LoadConstFalse;Ret). Flipping
     * JmpFalse↔JmpTrue (or the Long forms) constant-folds the branch to
     * the feature side.
     */
    private fun jumpFlipPlan(
        bytes: ByteArray,
        bundle: Bundle,
        version: Int,
        ranges: List<IntRange>,
        fn: FunctionInfo
    ): GatePatchPlan? {
        val falseOpcode = HermesOpcodeTables.LOAD_CONST_FALSE[version] ?: return null
        val retOpcode = HermesOpcodeTables.RET[version] ?: return null
        val jmpFalse = HermesOpcodeTables.JMP_FALSE[version] ?: return null
        val jmpTrue = HermesOpcodeTables.JMP_TRUE[version] ?: return null
        val jmpFalseLong = HermesOpcodeTables.JMP_FALSE_LONG[version] ?: return null
        val jmpTrueLong = HermesOpcodeTables.JMP_TRUE_LONG[version] ?: return null

        fun blockIsLockedReturn(fromIndex: Int): Boolean {
            var j = fromIndex
            val limit = minOf(ranges.size, fromIndex + 4)
            while (j < limit) {
                val op = bytes[ranges[j].first].toInt() and 0xFF
                // A Ret ends this block: never scan into the next block
                // (the fallthrough side must not "borrow" the locked
                // block's LoadConstFalse;Ret that follows the feature Ret).
                if (op == retOpcode) return false
                if (op == falseOpcode) {
                    val next = ranges.getOrNull(j + 1)
                    if (next != null && (bytes[next.first].toInt() and 0xFF) == retOpcode) {
                        return true
                    }
                }
                j++
            }
            return false
        }

        for ((jumpIndex, range) in ranges.withIndex()) {
            val site = range.first
            val opcode = bytes[site].toInt() and 0xFF
            val isLong = opcode == jmpFalseLong || opcode == jmpTrueLong
            val isShort = opcode == jmpFalse || opcode == jmpTrue
            if (!isLong && !isShort) continue
            val regPos = site + if (isLong) 5 else 2
            if (regPos > range.last) continue
            val jumpReg = bytes[regPos].toInt() and 0xFF
            if (jumpIndex == 0) continue
            val prev = ranges[jumpIndex - 1]
            if ((bytes[prev.first].toInt() and 0xFF) != falseOpcode) continue
            if ((bytes[prev.first + 1].toInt() and 0xFF) != jumpReg) continue
            val addr = if (isLong) {
                u32(bytes, site + 1).toInt()
            } else {
                bytes[site + 1].toByte().toInt()
            }
            val targetIndex = ranges.indexOfFirst { it.first == site + addr }
            if (targetIndex < 0) continue
            val targetLocked = blockIsLockedReturn(targetIndex)
            val fallLocked = blockIsLockedReturn(jumpIndex + 1)
            val flipMakesSense = when (opcode) {
                jmpFalse, jmpFalseLong -> targetLocked && !fallLocked
                else -> fallLocked && !targetLocked // JmpTrue forms
            }
            if (!flipMakesSense) continue
            return GatePatchPlan(
                GatePatchMode.JUMP_FLIP, listOf(site), fn.bytecodeOffset, fn.bytecodeSize
            )
        }
        return null
    }

    /**
     * Applies the [gatePatchPlan] for one function: body replacement for
     * pure getters, in-place flips for single/multi LoadConstFalse sites.
     * Refuses (bytes = null) unless the plan verifies and the patched
     * bundle re-parses with no LoadConstFalse left in the function.
     */
    fun patchHermesGateFunction(bytes: ByteArray, bundle: Bundle, functionIndex: Int): HermesPatchResult {
        val version = bundle.header.version
        val plan = gatePatchPlan(bytes, bundle, functionIndex)
            ?: return HermesPatchResult(
                null,
                "function #$functionIndex is not a safely patchable Hermes gate " +
                    "(no walker-verified LoadConstFalse plan for HBC v$version)"
            )
        val trueOpcode = HermesOpcodeTables.LOAD_CONST_TRUE.getValue(version)
        return when (plan.mode) {
            GatePatchMode.SINGLE -> patchSingleLoadConstFalse(bytes, bundle, functionIndex)
            GatePatchMode.MULTI -> {
                val patched = bytes.copyOf()
                for (site in plan.sites) patched[site] = trueOpcode.toByte()
                if (verifyHermesGatePatch(patched, version, functionIndex)) {
                    HermesPatchResult(patched, "flipped ${plan.sites.size} LoadConstFalse site(s) to LoadConstTrue in function #$functionIndex (HBC v$version)")
                } else {
                    HermesPatchResult(null, "patched bundle failed verification; refusing the write")
                }
            }
            GatePatchMode.JUMP_FLIP -> {
                val patched = bytes.copyOf()
                val expected = HashMap<Int, Int>()
                var ok = true
                for (site in plan.sites) {
                    val op = patched[site].toInt() and 0xFF
                    val flipped = when (op) {
                        HermesOpcodeTables.JMP_FALSE[version] ->
                            HermesOpcodeTables.JMP_TRUE[version]
                        HermesOpcodeTables.JMP_TRUE[version] ->
                            HermesOpcodeTables.JMP_FALSE[version]
                        HermesOpcodeTables.JMP_FALSE_LONG[version] ->
                            HermesOpcodeTables.JMP_TRUE_LONG[version]
                        HermesOpcodeTables.JMP_TRUE_LONG[version] ->
                            HermesOpcodeTables.JMP_FALSE_LONG[version]
                        else -> null
                    }
                    if (flipped == null) {
                        ok = false
                        continue
                    }
                    expected[site] = flipped
                    patched[site] = flipped.toByte()
                }
                val reparsed = if (ok) parse(patched) else null
                val verified = ok && reparsed != null &&
                    reparsed.header.version == version &&
                    instructionRanges(patched, reparsed, functionIndex) != null &&
                    expected.all { (site, flipped) ->
                        (patched[site].toInt() and 0xFF) == flipped
                    }
                if (verified) {
                    HermesPatchResult(patched, "flipped conditional jump opcode(s) at ${plan.sites.joinToString(", ") { "0x${it.toString(16)}" }} in function #$functionIndex (HBC v$version)")
                } else {
                    HermesPatchResult(null, "patched bundle failed verification; refusing the write")
                }
            }
            GatePatchMode.BODY_REPLACE -> {
                val retOpcode = HermesOpcodeTables.RET.getValue(version)
                val patched = bytes.copyOf()
                val start = plan.functionOffset
                patched[start] = trueOpcode.toByte()
                patched[start + 1] = 0
                patched[start + 2] = retOpcode.toByte()
                patched[start + 3] = 0
                for (i in start + 4 until start + plan.functionSize) {
                    patched[i] = 0
                }
                if (verifyHermesGatePatch(patched, version, functionIndex)) {
                    HermesPatchResult(patched, "replaced getter body in function #$functionIndex with LoadConstTrue;Ret (HBC v$version)")
                } else {
                    HermesPatchResult(null, "patched bundle failed verification; refusing the write")
                }
            }
        }
    }

    private fun verifyHermesGatePatch(patched: ByteArray, version: Int, functionIndex: Int): Boolean {
        val reparsed = parse(patched) ?: return false
        if (reparsed.header.version != version) return false
        return findLoadConstFalseSites(patched, reparsed, functionIndex).isEmpty()
    }

    /**
     * In-place LoadConstFalse -> LoadConstTrue flip for one gate function.
     * Both opcodes are single-byte opcodes with a Reg8 operand in every HBC
     * version, so the flip is same-size and changes no offsets. It only
     * fires when the walker verified exactly one LoadConstFalse site in the
     * function; anything else stays manual.
     */
    fun patchSingleLoadConstFalse(bytes: ByteArray, bundle: Bundle, functionIndex: Int): HermesPatchResult {
        val version = bundle.header.version
        val sizes = HermesOpcodeTables.SIZES[version]
        val falseOpcode = HermesOpcodeTables.LOAD_CONST_FALSE[version]
        val trueOpcode = HermesOpcodeTables.LOAD_CONST_TRUE[version]
        if (sizes == null || falseOpcode == null || trueOpcode == null ||
            falseOpcode !in sizes.indices || trueOpcode !in sizes.indices ||
            sizes[falseOpcode] != 2 || sizes[trueOpcode] != 2
        ) {
            return HermesPatchResult(
                null,
                "LoadConst opcodes are not single-byte/Reg8 in HBC v$version — manual patch only"
            )
        }
        val sites = findLoadConstFalseSites(bytes, bundle, functionIndex)
        if (sites.size != 1) {
            return HermesPatchResult(
                null,
                "expected exactly one LoadConstFalse in function #$functionIndex, found ${sites.size}"
            )
        }
        val patched = bytes.copyOf()
        patched[sites[0]] = trueOpcode.toByte()
        val reparsed = parse(patched)
            ?: return HermesPatchResult(null, "patched bundle no longer parses; refusing the write")
        if (reparsed.header.version != version) {
            return HermesPatchResult(null, "patched bundle header changed unexpectedly; refusing the write")
        }
        if (findLoadConstFalseSites(patched, reparsed, functionIndex).isNotEmpty()) {
            return HermesPatchResult(null, "patched bundle still contains LoadConstFalse; refusing the write")
        }
        return HermesPatchResult(
            patched,
            "flipped LoadConstFalse to LoadConstTrue at 0x${sites[0].toString(16)} " +
                "in function #$functionIndex (HBC v$version)"
        )
    }

    private fun layoutFor(bytes: ByteArray, version: Int, fileLength: Long): Layout = when {
        version <= 83 -> Layout("A", 16, 92, 96, null)
        version <= 86 -> Layout("B", 16, 96, 100, 84)
        version <= 96 -> Layout("C", 16, 104, 108, 92)
        version == 97 -> Layout("D", 12, 104, 108, 92)
        version == 98 -> chooseV98Layout(bytes, fileLength)
        else -> Layout("E", 12, 108, 112, 96)
    }

    /**
     * HBC 98 had a mid-version header change (class D vs class E). Both keep
     * 12-byte function headers, so string extraction is identical; this only
     * picks the best metadata offsets for display.
     */
    private fun chooseV98Layout(bytes: ByteArray, fileLength: Long): Layout {
        val d = Layout("D", 12, 104, 108, 92)
        val e = Layout("E", 12, 108, 112, 96)
        return if (layoutScore(bytes, d, fileLength) >= layoutScore(bytes, e, fileLength)) d else e
    }

    private fun layoutScore(bytes: ByteArray, layout: Layout, fileLength: Long): Int {
        var score = 0
        val debug = u32(bytes, layout.debugOffset)
        if (debug == 0L) {
            score += 2
        } else if (debug >= HEADER_SIZE.toLong() && debug < fileLength && debug % 4L == 0L) {
            score += 4
        } else {
            score -= 4
        }
        if ((u8(bytes, layout.optionsOffset) and 0xF8) != 0) score -= 2
        var zeros = 0
        var padding = 0
        for (i in layout.optionsOffset + 1 until HEADER_SIZE) {
            padding++
            if (bytes[i].toInt() == 0) zeros++
        }
        if (padding > 0) {
            score += when {
                zeros == padding -> 5
                zeros * 10 >= padding * 8 -> 1
                else -> -3
            }
        }
        val segment = layout.segmentOffset?.let { u32(bytes, it) } ?: 0L
        if (segment in 0L..0xFFFFL) score += 1
        return score
    }

    private fun decodeUtf16(bytes: ByteArray, offset: Int, charCount: Int): String {
        val chars = CharArray(charCount)
        for (i in 0 until charCount) {
            val pos = offset + i * 2
            val lo = bytes[pos].toInt() and 0xFF
            val hi = bytes[pos + 1].toInt() and 0xFF
            chars[i] = ((hi shl 8) or lo).toChar()
        }
        return String(chars)
    }

    private fun readLong(bytes: ByteArray): Long {
        var value = 0L
        for (i in 0 until 8) {
            value = value or ((bytes[i].toLong() and 0xFFL) shl (8 * i))
        }
        return value
    }

    private fun u8(bytes: ByteArray, offset: Int): Int = bytes[offset].toInt() and 0xFF

    private fun u16(bytes: ByteArray, offset: Int): Long =
        (bytes[offset].toLong() and 0xFFL) or
            ((bytes[offset + 1].toLong() and 0xFFL) shl 8)

    private fun u32(bytes: ByteArray, offset: Int): Long =
        (bytes[offset].toLong() and 0xFFL) or
            ((bytes[offset + 1].toLong() and 0xFFL) shl 8) or
            ((bytes[offset + 2].toLong() and 0xFFL) shl 16) or
            ((bytes[offset + 3].toLong() and 0xFFL) shl 24)
}
