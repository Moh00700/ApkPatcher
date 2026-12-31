package com.apkpatcher.analyzer


/**
 * Minimal, dependency-free inspector and IL patcher for managed .NET / Mono
 * assemblies (Unity Mono `Assembly-CSharp.dll` and plain Xamarin app DLLs).
 *
 * Only boolean-returning gate methods are considered. A method qualifies when
 * its name looks like a premium/entitlement gate, or when its IL body loads a
 * string literal that mentions premium/license/purchase wording. Patching
 * replaces the method body header at its original RVA with a tiny header that
 * executes:
 *
 *     ldc.i4.1   // push true
 *     ret        // return the boolean
 *
 * The rewritten bytes are the same length or shorter than the original body,
 * so no metadata offsets change. Assembly stores (.blob / libassemblies*.so)
 * are not modified here and stay manual-only.
 */
object DotNetAssemblyPatcher {
    const val PATCH_ENGINE = "dotnet"

    private const val MAX_METHODS = 12_000
    private const val MAX_BODY_BYTES = 512 * 1024
    private const val MAX_CANDIDATES = 24
    private const val MAX_STRING_CHARS = 256

    private const val TABLE_MODULE = 0
    private const val TABLE_TYPEREF = 1
    private const val TABLE_TYPEDEF = 2
    private const val TABLE_FIELDPTR = 3
    private const val TABLE_FIELD = 4
    private const val TABLE_METHODPTR = 5
    private const val TABLE_METHODDEF = 6
    private const val TABLE_PARAM = 8
    private const val TABLE_MODULEREF = 26
    private const val TABLE_TYPESPEC = 27
    private const val TABLE_ASSEMBLYREF = 35

    private val PREMIUM_NAME = Regex(
        "(?i)(premium|\\bvip\\b|subscri|licen[cs]|purchas|entitle|paywall|unlock|" +
            "trial|adfree|no_?ads|ispro\\b|haspro\\b|" +
            "pro(?:user|member|version|mode|feature|unlock|access|plan|status|active|upgrade)|" +
            "prounlock|proversion)"
    )

    private val PREMIUM_LITERAL = Regex(
        "(?i)(premium|\\bvip\\b|subscri|licen[cs]|purchas|entitle|paywall|unlock|" +
            "in-?app|\\btrial\\b|upgrade|billing|\\bsku\\b)"
    )

    data class Candidate(
        val token: Int,
        val name: String,
        val declaringType: String,
        val rva: Int,
        val fileOffset: Int,
        val reason: String,
        val matchedLiteral: String? = null,
        /** Total method body size in bytes (header + IL), used to avoid overruns. */
        val bodySize: Int = 0
    ) {
        val label: String
            get() = if (declaringType.isNotBlank()) "$declaringType.$name" else name
    }

    data class Inspection(
        val valid: Boolean,
        val candidates: List<Candidate>,
        val methodCount: Int,
        val detail: String
    )

    data class PatchResult(
        val bytes: ByteArray,
        val patched: List<Candidate>,
        val failed: List<String>
    )

    fun inspect(bytes: ByteArray, maxCandidates: Int = MAX_CANDIDATES): Inspection {
        val image = try {
            Image.parse(bytes)
        } catch (_: Throwable) {
            null
        } ?: return Inspection(false, emptyList(), 0, "not a readable .NET assembly")

        return try {
            inspect(image, maxCandidates)
        } catch (_: Throwable) {
            Inspection(false, emptyList(), 0, "metadata parse failed")
        }
    }

    fun patch(bytes: ByteArray, tokens: Set<Int>? = null): PatchResult {
        val out = bytes.copyOf()
        val inspection = inspect(out, MAX_CANDIDATES)
        if (!inspection.valid) {
            return PatchResult(out, emptyList(), listOf(inspection.detail))
        }
        val patched = ArrayList<Candidate>()
        val failed = ArrayList<String>()
        for (c in inspection.candidates) {
            if (tokens != null && c.token !in tokens) continue
            if (c.fileOffset < 0 || c.fileOffset.toLong() + 3 > out.size.toLong()) {
                failed.add("${c.label}: body out of bounds")
                continue
            }
            // Replacing the header with a tiny header writes 3 bytes. A method
            // whose original body is only 2 bytes (a 1-byte tiny body) would
            // overrun into the next method body, so refuse that case.
            if (c.bodySize < 3) {
                failed.add("${c.label}: method body too small to rewrite (${c.bodySize} byte(s))")
                continue
            }
            // Tiny method header: code size 2, then ldc.i4.1 + ret.
            out[c.fileOffset] = 0x0A.toByte()
            out[c.fileOffset + 1] = 0x17.toByte()
            out[c.fileOffset + 2] = 0x2A.toByte()
            patched.add(c)
        }
        return PatchResult(out, patched, failed)
    }

    private fun inspect(image: Image, maxCandidates: Int): Inspection {
        val typeByMethod = image.typeNamesByMethod()
        val candidates = ArrayList<Candidate>()
        var methods = 0
        val total = minOf(image.rows[TABLE_METHODDEF], MAX_METHODS)
        for (i in 0 until total) {
            val row = image.methodDefRow(i) ?: continue
            methods++
            val name = image.stringAt(row.nameIndex)
            if (name.isBlank()) continue
            if (name == ".ctor" || name == ".cctor") continue
            if ((row.flags and 0x0400) != 0) continue // abstract
            if ((row.implFlags and 0x0003) != 0) continue // native/runtime code
            if (row.rva == 0 || image.rvaToOffset(row.rva) == null) continue

            val signature = image.blobAt(row.signatureIndex) ?: continue
            if (!returnsBoolean(signature)) continue

            val declaringType = typeByMethod[i + 1].orEmpty()
            val nameMatch = PREMIUM_NAME.containsMatchIn(name) ||
                PREMIUM_NAME.containsMatchIn(declaringType)
            val body = image.bodyInfo(row.rva) ?: continue
            val literal = image.premiumLiteral(body)
            if (!nameMatch && literal == null) continue

            val reason = when {
                nameMatch && literal != null -> "name match + literal \"${literal.take(60)}\""
                nameMatch -> "gate-like method name"
                else -> "premium literal \"${(literal ?: "").take(60)}\""
            }
            candidates.add(
                Candidate(
                    token = 0x06000000 or (i + 1),
                    name = name,
                    declaringType = declaringType,
                    rva = row.rva,
                    fileOffset = image.rvaToOffset(row.rva) ?: continue,
                    reason = reason,
                    matchedLiteral = literal,
                    bodySize = (body.codeOffset - body.headerOffset) + body.codeSize
                )
            )
        }
        val ranked = candidates.sortedWith(
            compareByDescending<Candidate> { c ->
                (if (c.matchedLiteral != null) 2 else 0) + (if (c.declaringType.isNotBlank()) 1 else 0)
            }.thenBy { it.token }
        ).take(maxCandidates.coerceAtLeast(1))
        val detail = if (ranked.isEmpty()) {
            "$methods method(s) inspected; no boolean gate candidate"
        } else {
            "$methods method(s) inspected; ${ranked.size} boolean gate candidate(s)"
        }
        return Inspection(true, ranked, methods, detail)
    }

    private fun returnsBoolean(blob: ByteArray): Boolean {
        if (blob.isEmpty()) return false
        var p = 0
        val cc = blob[p++].toInt() and 0xFF
        if ((cc and 0x10) != 0) {
            p = skipCompressedUInt(blob, p) ?: return false
        }
        p = skipCompressedUInt(blob, p) ?: return false
        if (p >= blob.size) return false
        return (blob[p].toInt() and 0xFF) == 0x02
    }

    private fun skipCompressedUInt(buf: ByteArray, start: Int): Int? {
        if (start < 0 || start >= buf.size) return null
        val b0 = buf[start].toInt() and 0xFF
        return when {
            (b0 and 0x80) == 0 -> start + 1
            (b0 and 0xC0) == 0x80 -> if (start + 2 <= buf.size) start + 2 else null
            else -> if (start + 4 <= buf.size) start + 4 else null
        }
    }

    private data class MethodRow(
        val rva: Int,
        val implFlags: Int,
        val flags: Int,
        val nameIndex: Int,
        val signatureIndex: Int
    )

    private data class BodyInfo(
        val headerOffset: Int,
        val codeOffset: Int,
        val codeSize: Int
    )

    private class Section(
        val virtualAddress: Int,
        val virtualSize: Int,
        val rawPointer: Int,
        val rawSize: Int
    )

    private class Image(
        val bytes: ByteArray,
        private val sections: List<Section>,
        private val streams: Map<String, Pair<Int, Int>>,
        private val metaOffset: Int,
        val heapSizes: Int,
        val rows: IntArray,
        private val tablesStart: Int,
        private val stringsIndexSize: Int,
        private val blobIndexSize: Int,
        private val rowSizes: IntArray,
        private val tableOffsets: IntArray,
        private val stringsBase: Int,
        private val stringsEnd: Int,
        private val usBase: Int,
        private val usEnd: Int,
        private val blobBase: Int,
        private val blobEnd: Int
    ) {
        companion object {
            fun parse(bytes: ByteArray): Image? {
                if (bytes.size < 0x40) return null
                if (u16(bytes, 0) != 0x5A4D) return null // MZ
                val pe = u32(bytes, 0x3C)
                if (pe < 0 || pe + 24 > bytes.size.toLong()) return null
                if (u32(bytes, pe.toInt()) != 0x00004550L) return null // PE\0\0
                val coff = pe.toInt() + 4
                val numSections = u16(bytes, coff + 2)
                val optSize = u16(bytes, coff + 16)
                if (numSections <= 0 || numSections > 64) return null
                val opt = coff + 20
                if (opt + optSize > bytes.size) return null
                val magic = u16(bytes, opt)
                if (magic != 0x10B && magic != 0x20B) return null
                val pe32 = magic == 0x10B
                if (optSize < if (pe32) 96 else 112) return null
                val dirBase = opt + if (pe32) 96 else 112
                val sectionBase = opt + optSize
                if (sectionBase + numSections * 40 > bytes.size) return null
                val sections = ArrayList<Section>(numSections)
                for (i in 0 until numSections) {
                    val p = sectionBase + i * 40
                    val vsize = u32(bytes, p + 8).toInt()
                    val va = u32(bytes, p + 12).toInt()
                    val rawSize = u32(bytes, p + 16).toInt()
                    val rawPtr = u32(bytes, p + 20).toInt()
                    sections.add(Section(va, vsize, rawPtr, rawSize))
                }

                fun rvaToOffset(rva: Int): Int? {
                    if (rva <= 0) return null
                    for (s in sections) {
                        if (s.rawSize <= 0) continue
                        val delta = rva.toLong() - s.virtualAddress.toLong()
                        // Only file-backed bytes are valid targets. Mapping into a
                        // zero-filled virtual tail used to read into the next file region.
                        if (delta >= 0 && delta < s.rawSize.toLong()) {
                            val off = s.rawPointer.toLong() + delta
                            if (off < 0 || off >= bytes.size.toLong()) return null
                            return off.toInt()
                        }
                    }
                    return null
                }

                val dirCount = u32(bytes, opt + if (pe32) 92 else 108)
                if (dirCount < 15 || dirBase + 15 * 8 > opt + optSize) return null
                val cliDir = dirBase + 14 * 8
                if (cliDir + 8 > bytes.size) return null
                val cliRva = u32(bytes, cliDir).toInt()
                if (cliRva <= 0) return null
                val cliOff = rvaToOffset(cliRva) ?: return null
                if (cliOff + 72 > bytes.size) return null
                val metaRva = u32(bytes, cliOff + 8).toInt()
                val metaSizeLong = u32(bytes, cliOff + 12)
                if (metaRva <= 0 || metaSizeLong <= 0 || metaSizeLong > Int.MAX_VALUE.toLong()) return null
                val metaSize = metaSizeLong.toInt()
                val metaOff = rvaToOffset(metaRva) ?: return null
                if (metaOff.toLong() + metaSize > bytes.size.toLong()) return null
                if (u32(bytes, metaOff) != 0x424A5342L) return null // BSJB

                val versionLen = u32(bytes, metaOff + 12).toInt()
                if (versionLen < 0 || versionLen > 512) return null
                var pos = metaOff + 16 + ((versionLen + 3) and 3.inv())
                if (pos + 4 > bytes.size) return null
                val streamCount = u16(bytes, pos + 2)
                if (streamCount <= 0 || streamCount > 32) return null
                pos += 4
                val streams = HashMap<String, Pair<Int, Int>>()
                for (i in 0 until streamCount) {
                    if (pos + 8 > bytes.size) return null
                    val offsetLong = u32(bytes, pos)
                    val sizeLong = u32(bytes, pos + 4)
                    val nameStart = pos + 8
                    var end = nameStart
                    while (end < bytes.size && end - nameStart < 32 && bytes[end].toInt() != 0) end++
                    if (end >= bytes.size) return null
                    val name = String(bytes, nameStart, end - nameStart, Charsets.UTF_8)
                    val padded = ((end - nameStart + 1 + 3) and 3.inv())
                    pos = nameStart + padded
                    if (pos > bytes.size) return null
                    if (offsetLong < 0 || sizeLong < 0 ||
                        offsetLong + sizeLong > metaSizeLong
                    ) return null
                    streams[name] = offsetLong.toInt() to sizeLong.toInt()
                }

                val tablesEntry = streams["#~"] ?: streams["#-"] ?: return null
                val stringsEntry = streams["#Strings"] ?: return null
                val usEntry = streams["#US"] // optional: a module may have no user strings
                val blobEntry = streams["#Blob"] ?: return null
                val tablesBaseLong = metaOff.toLong() + tablesEntry.first.toLong()
                val tablesEnd = tablesBaseLong + tablesEntry.second.toLong()
                if (tablesBaseLong < 0 || tablesBaseLong + 24 > bytes.size.toLong() ||
                    tablesEntry.second < 24 || tablesEnd > bytes.size.toLong()
                ) return null
                val tablesBase = tablesBaseLong.toInt()
                val heapSizes = bytes[tablesBase + 6].toInt() and 0xFF
                val valid = u64(bytes, tablesBase + 8)
                var p = tablesBase + 24
                val rows = IntArray(64)
                for (i in 0 until 64) {
                    if (((valid ushr i) and 1L) != 0L) {
                        if (p.toLong() + 4 > tablesEnd) return null
                        val count = u32(bytes, p)
                        if (count < 0 || count > 2_000_000L) return null
                        rows[i] = count.toInt()
                        p += 4
                    }
                }
                val tablesStart = p

                val stringsIndexSize = if ((heapSizes and 0x01) != 0) 4 else 2
                val guidIndexSize = if ((heapSizes and 0x02) != 0) 4 else 2
                val blobIndexSize = if ((heapSizes and 0x04) != 0) 4 else 2

                fun tableIndexSize(rowCount: Int) = if (rowCount > 0xFFFF) 4 else 2

                fun codedIndexSize(tagBits: Int, vararg tables: Int): Int {
                    var maxRows = 0
                    for (t in tables) {
                        if (t in 0..63 && rows[t] > maxRows) maxRows = rows[t]
                    }
                    val limit = (1 shl (16 - tagBits)) - 1
                    return if (maxRows <= limit) 2 else 4
                }

                val typeDefOrRef = codedIndexSize(2, TABLE_TYPEDEF, TABLE_TYPEREF, TABLE_TYPESPEC)
                val resolutionScope = codedIndexSize(
                    2, TABLE_MODULE, TABLE_MODULEREF, TABLE_ASSEMBLYREF, TABLE_TYPEREF
                )
                val fieldIndex = tableIndexSize(rows[TABLE_FIELD])
                val methodIndex = tableIndexSize(rows[TABLE_METHODDEF])
                val paramIndex = tableIndexSize(rows[TABLE_PARAM])

                val rowSizes = IntArray(7)
                rowSizes[TABLE_MODULE] = 2 + stringsIndexSize + 3 * guidIndexSize
                rowSizes[TABLE_TYPEREF] = resolutionScope + stringsIndexSize * 2
                rowSizes[TABLE_TYPEDEF] =
                    4 + stringsIndexSize * 2 + typeDefOrRef + fieldIndex + methodIndex
                rowSizes[TABLE_FIELDPTR] = fieldIndex
                rowSizes[TABLE_FIELD] = 2 + stringsIndexSize + blobIndexSize
                rowSizes[TABLE_METHODPTR] = methodIndex
                rowSizes[TABLE_METHODDEF] =
                    4 + 2 + 2 + stringsIndexSize + blobIndexSize + paramIndex

                val tableOffsets = IntArray(7)
                var cursor = tablesStart.toLong()
                for (t in 0..TABLE_METHODDEF) {
                    if (cursor < tablesBaseLong || cursor > tablesEnd) return null
                    tableOffsets[t] = cursor.toInt()
                    cursor += rows[t].toLong() * rowSizes[t].toLong()
                    if (cursor > tablesEnd) return null
                }

                val stringsBase = metaOff + stringsEntry.first
                val stringsEnd = minOf(bytes.size.toLong(), stringsBase.toLong() + stringsEntry.second)
                    .coerceAtLeast(stringsBase.toLong()).toInt()
                val usBase = if (usEntry != null) metaOff + usEntry.first else 0
                val usEnd = if (usEntry != null) {
                    minOf(bytes.size.toLong(), usBase.toLong() + usEntry.second)
                        .coerceAtLeast(usBase.toLong()).toInt()
                } else {
                    0
                }
                val blobBase = metaOff + blobEntry.first
                val blobEnd = minOf(bytes.size.toLong(), blobBase.toLong() + blobEntry.second)
                    .coerceAtLeast(blobBase.toLong()).toInt()

                return Image(
                    bytes = bytes,
                    sections = sections,
                    streams = streams,
                    metaOffset = metaOff,
                    heapSizes = heapSizes,
                    rows = rows,
                    tablesStart = tablesStart,
                    stringsIndexSize = stringsIndexSize,
                    blobIndexSize = blobIndexSize,
                    rowSizes = rowSizes,
                    tableOffsets = tableOffsets,
                    stringsBase = stringsBase,
                    stringsEnd = stringsEnd,
                    usBase = usBase,
                    usEnd = usEnd,
                    blobBase = blobBase,
                    blobEnd = blobEnd
                )
            }

            private fun u16(buf: ByteArray, offset: Int): Int {
                if (offset < 0 || offset + 2 > buf.size) return -1
                return (buf[offset].toInt() and 0xFF) or
                    ((buf[offset + 1].toInt() and 0xFF) shl 8)
            }

            private fun u32(buf: ByteArray, offset: Int): Long {
                if (offset < 0 || offset + 4 > buf.size) return -1L
                return (buf[offset].toLong() and 0xFFL) or
                    ((buf[offset + 1].toLong() and 0xFFL) shl 8) or
                    ((buf[offset + 2].toLong() and 0xFFL) shl 16) or
                    ((buf[offset + 3].toLong() and 0xFFL) shl 24)
            }

            private fun u64(buf: ByteArray, offset: Int): Long {
                if (offset < 0 || offset + 8 > buf.size) return 0L
                var value = 0L
                for (i in 0 until 8) {
                    value = value or ((buf[offset + i].toLong() and 0xFFL) shl (8 * i))
                }
                return value
            }
        }

        fun rvaToOffset(rva: Int): Int? {
            if (rva <= 0) return null
            for (s in sections) {
                if (s.rawSize <= 0) continue
                val delta = rva.toLong() - s.virtualAddress.toLong()
                if (delta >= 0 && delta < s.rawSize.toLong()) {
                    val off = s.rawPointer.toLong() + delta
                    if (off < 0 || off >= bytes.size.toLong()) return null
                    return off.toInt()
                }
            }
            return null
        }

        private fun readIndex(offset: Int, size: Int): Int {
            if (offset < 0 || offset + size > bytes.size) return -1
            return if (size == 4) {
                val v = (bytes[offset].toInt() and 0xFF) or
                    ((bytes[offset + 1].toInt() and 0xFF) shl 8) or
                    ((bytes[offset + 2].toInt() and 0xFF) shl 16) or
                    ((bytes[offset + 3].toInt() and 0xFF) shl 24)
                v
            } else {
                (bytes[offset].toInt() and 0xFF) or
                    ((bytes[offset + 1].toInt() and 0xFF) shl 8)
            }
        }

        private fun u16(offset: Int): Int {
            if (offset < 0 || offset + 2 > bytes.size) return -1
            return (bytes[offset].toInt() and 0xFF) or
                ((bytes[offset + 1].toInt() and 0xFF) shl 8)
        }

        private fun u32(offset: Int): Long {
            if (offset < 0 || offset + 4 > bytes.size) return -1L
            return (bytes[offset].toLong() and 0xFFL) or
                ((bytes[offset + 1].toLong() and 0xFFL) shl 8) or
                ((bytes[offset + 2].toLong() and 0xFFL) shl 16) or
                ((bytes[offset + 3].toLong() and 0xFFL) shl 24)
        }

        fun stringAt(index: Int): String {
            if (index < 0) return ""
            val start = stringsBase + index
            if (start < stringsBase || start >= stringsEnd) return ""
            var end = start
            while (end < stringsEnd && bytes[end].toInt() != 0 && end - start < MAX_STRING_CHARS * 4) end++
            return String(bytes, start, end - start, Charsets.UTF_8)
        }

        fun blobAt(index: Int): ByteArray? {
            if (index < 0) return null
            val start = blobBase + index
            if (start < blobBase || start >= blobEnd) return null
            val lengthAndPos = compressedUInt(start, blobEnd) ?: return null
            val length = lengthAndPos.first
            val dataStart = lengthAndPos.second
            if (length < 0 || dataStart + length > blobEnd) return null
            return bytes.copyOfRange(dataStart, dataStart + length)
        }

        private fun compressedUInt(start: Int, limit: Int): Pair<Int, Int>? {
            if (start < 0 || start >= limit) return null
            val b0 = bytes[start].toInt() and 0xFF
            return when {
                (b0 and 0x80) == 0 -> b0 to (start + 1)
                (b0 and 0xC0) == 0x80 -> {
                    if (start + 2 > limit) null
                    else (((b0 and 0x3F) shl 8) or (bytes[start + 1].toInt() and 0xFF)) to (start + 2)
                }
                else -> {
                    if (start + 4 > limit) null
                    else {
                        val value = ((b0 and 0x1F) shl 24) or
                            ((bytes[start + 1].toInt() and 0xFF) shl 16) or
                            ((bytes[start + 2].toInt() and 0xFF) shl 8) or
                            (bytes[start + 3].toInt() and 0xFF)
                        value to (start + 4)
                    }
                }
            }
        }

        private fun userStringAt(offset: Int): String? {
            if (offset <= 0 || usBase <= 0) return null
            val start = usBase + offset
            if (start < usBase || start >= usEnd) return null
            val lengthAndPos = compressedUInt(start, usEnd) ?: return null
            val length = lengthAndPos.first
            val dataStart = lengthAndPos.second
            if (length <= 0) return ""
            val byteLen = minOf(length, usEnd - dataStart)
            if (byteLen <= 0) return ""
            val charCount = minOf(byteLen / 2, MAX_STRING_CHARS)
            val chars = CharArray(charCount)
            var count = 0
            for (i in 0 until charCount) {
                val p = dataStart + i * 2
                val lo = bytes[p].toInt() and 0xFF
                val hi = bytes[p + 1].toInt() and 0xFF
                val ch = ((hi shl 8) or lo).toChar()
                if (ch == '\u0000' && i == charCount - 1) continue
                chars[count++] = ch
            }
            return String(chars, 0, count)
        }

        fun methodDefRow(index: Int): MethodRow? {
            if (index < 0 || index >= rows[TABLE_METHODDEF]) return null
            val size = rowSizes[TABLE_METHODDEF]
            val off = tableOffsets[TABLE_METHODDEF].toLong() + index.toLong() * size.toLong()
            if (off < 0 || off + size > bytes.size.toLong()) return null
            val p = off.toInt()
            val rva = u32(p).toInt()
            if (rva <= 0) return null
            val implFlags = u16(p + 4)
            val flags = u16(p + 6)
            val nameIndex = readIndex(p + 8, stringsIndexSize)
            val sigIndex = readIndex(p + 8 + stringsIndexSize, blobIndexSize)
            if (nameIndex < 0 || sigIndex < 0) return null
            return MethodRow(rva, implFlags, flags, nameIndex, sigIndex)
        }

        /**
         * Maps a 1-based MethodDef row index to its declaring type's full name.
         *
         * In `#-` (uncompressed) metadata streams, TypeDef.MethodList indexes
         * the MethodPtr table rather than MethodDef directly: each MethodPtr
         * row holds the 1-based MethodDef row index it stands for. In `#~`
         * streams there is no MethodPtr table and MethodList is direct.
         */
        fun typeNamesByMethod(): Array<String?> {
            val result = arrayOfNulls<String>(rows[TABLE_METHODDEF] + 1)
            // No arbitrary cap: row counts were validated (<= 2,000,000) and
            // the table region was validated to fit the stream at parse time,
            // and the loop below also breaks at the file bounds. Capping here
            // used to attribute every method past type #4096 to type #4096.
            val typeCount = rows[TABLE_TYPEDEF]
            if (typeCount <= 0) return result
            val size = rowSizes[TABLE_TYPEDEF]
            val methodIndexSize = if (rows[TABLE_METHODDEF] > 0xFFFF) 4 else 2
            val fieldIndexSize = if (rows[TABLE_FIELD] > 0xFFFF) 4 else 2
            val typeDefOrRef = if (maxOf(rows[TABLE_TYPEDEF], rows[TABLE_TYPEREF], rows[TABLE_TYPESPEC]) <= 16383) 2 else 4
            val methodPtrRows = rows[TABLE_METHODPTR]
            val useMethodPtr = methodPtrRows > 0 && streams.containsKey("#-")

            fun resolveMethodList(rawMethodList: Int): Int? {
                if (!useMethodPtr) return rawMethodList
                // One-past-the-end sentinel (last type owns no methods).
                if (rawMethodList == methodPtrRows + 1) return rows[TABLE_METHODDEF] + 1
                val ptrIndex = rawMethodList - 1
                if (ptrIndex < 0 || ptrIndex >= methodPtrRows) return null
                val ptrOff = tableOffsets[TABLE_METHODPTR].toLong() +
                    ptrIndex.toLong() * methodIndexSize.toLong()
                if (ptrOff < 0 || ptrOff + methodIndexSize > bytes.size.toLong()) return null
                return readIndex(ptrOff.toInt(), methodIndexSize).takeIf { it > 0 }
            }

            val starts = ArrayList<Pair<Int, String>>()
            for (i in 0 until typeCount) {
                val off = tableOffsets[TABLE_TYPEDEF].toLong() + i.toLong() * size.toLong()
                if (off < 0 || off + size > bytes.size.toLong()) break
                val p = off.toInt()
                val nameIndex = readIndex(p + 4, stringsIndexSize)
                val nsIndex = readIndex(p + 4 + stringsIndexSize, stringsIndexSize)
                val methodListOffset = p + 4 + 2 * stringsIndexSize + typeDefOrRef + fieldIndexSize
                val rawMethodList = readIndex(methodListOffset, methodIndexSize)
                if (nameIndex < 0 || rawMethodList < 0) continue
                val methodList = resolveMethodList(rawMethodList) ?: continue
                val name = stringAt(nameIndex)
                val ns = if (nsIndex >= 0) stringAt(nsIndex) else ""
                val full = if (ns.isNotBlank()) "$ns.$name" else name
                starts.add(maxOf(1, methodList) to full)
            }
            if (starts.isEmpty()) return result
            starts.sortBy { it.first }
            var s = 0
            for (m in 1 until result.size) {
                while (s + 1 < starts.size && starts[s + 1].first <= m) s++
                if (starts[s].first <= m) result[m] = starts[s].second
            }
            return result
        }

        fun bodyInfo(rva: Int): BodyInfo? {
            val off = rvaToOffset(rva) ?: return null
            if (off < 0 || off + 1 > bytes.size) return null
            val b0 = bytes[off].toInt() and 0xFF
            return when {
                (b0 and 0x03) == 0x02 -> {
                    val codeSize = b0 ushr 2
                    if (codeSize <= 0) return null
                    if (off + 1 + codeSize > bytes.size) return null
                    BodyInfo(off, off + 1, codeSize)
                }
                (b0 and 0x03) == 0x03 -> {
                    if (off + 12 > bytes.size) return null
                    val flags = b0 or ((bytes[off + 1].toInt() and 0xFF) shl 8)
                    val headerSize = (flags ushr 12) * 4
                    if (headerSize < 12 || off + headerSize > bytes.size) return null
                    val codeSizeLong = u32(off + 4)
                    if (codeSizeLong <= 0 || codeSizeLong > MAX_BODY_BYTES.toLong()) return null
                    val codeSize = codeSizeLong.toInt()
                    if (off + headerSize + codeSize > bytes.size) return null
                    BodyInfo(off, off + headerSize, codeSize)
                }
                else -> null
            }
        }

        fun premiumLiteral(body: BodyInfo): String? {
            val end = body.codeOffset + body.codeSize
            if (body.codeOffset < 0 || end > bytes.size) return null
            var p = body.codeOffset
            // Walk real IL instruction boundaries instead of scanning for byte
            // 0x72: ldstr tokens can appear inside other operands and trigger
            // false premium-gate matches.
            while (p < end) {
                val opcode = bytes[p].toInt() and 0xFF
                if (opcode == 0x72) { // ldstr <4-byte user-string token>
                    if (p + 5 > end) return null
                    val token = (bytes[p + 1].toInt() and 0xFF) or
                        ((bytes[p + 2].toInt() and 0xFF) shl 8) or
                        ((bytes[p + 3].toInt() and 0xFF) shl 16) or
                        ((bytes[p + 4].toInt() and 0xFF) shl 24)
                    if ((token ushr 24) == 0x70) {
                        val text = userStringAt(token and 0x00FFFFFF)
                        if (!text.isNullOrBlank() && PREMIUM_LITERAL.containsMatchIn(text)) {
                            return text.take(120)
                        }
                    }
                    p += 5
                    continue
                }
                val size = ilInstructionSize(opcode, p, end) ?: return null
                if (size <= 0 || p.toLong() + size > end.toLong()) return null
                p += size
            }
            return null
        }

        /** Total IL instruction size (opcode + operands), or null if unknown/truncated. */
        private fun ilInstructionSize(opcode: Int, p: Int, end: Int): Int? {
            if (opcode == 0xFE) {
                if (p + 2 > end) return null
                return when (bytes[p + 1].toInt() and 0xFF) {
                    // Two-byte no-operand / one-byte-operand prefix instructions.
                    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x0F, 0x11, 0x13, 0x14,
                    0x17, 0x18, 0x1A, 0x1D, 0x1E -> 2
                    // Prefix + 4-byte metadata token.
                    0x06, 0x07, 0x15, 0x16, 0x1C -> 6
                    // Prefix + 2-byte variable index.
                    0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E -> 4
                    // Prefix + 1-byte operand.
                    0x12, 0x19 -> 3
                    else -> null
                }
            }
            return when (opcode) {
                // ldarg.s, ldarga.s, starg.s, ldloc.s, ldloca.s, stloc.s
                in 0x0E..0x13, 0x1F, in 0x2B..0x37, 0xDE -> 2
                // 4-byte immediate or metadata token operands.
                0x20, 0x22, in 0x27..0x29, in 0x38..0x44, in 0x6F..0x75, 0x79,
                in 0x7B..0x81, 0x8C, 0x8D, 0x8F, 0xA3, 0xA4, 0xA5, 0xC2, 0xC6,
                0xD0, 0xDD -> 5
                // 8-byte immediate operands.
                0x21, 0x23 -> 9
                0x45 -> { // switch: 4-byte count + count * 4-byte offsets
                    if (p + 5 > end) return null
                    val count = (bytes[p + 1].toInt() and 0xFF) or
                        ((bytes[p + 2].toInt() and 0xFF) shl 8) or
                        ((bytes[p + 3].toInt() and 0xFF) shl 16) or
                        ((bytes[p + 4].toInt() and 0xFF) shl 24)
                    if (count < 0 || count > (end - p - 5) / 4) return null
                    5 + count * 4
                }
                // No-operand instructions.
                in 0x00..0x0D, in 0x14..0x1E, 0x25, 0x26, 0x2A, in 0x46..0x6E, 0x76,
                0x7A, in 0x82..0x8B, 0x8E, in 0x90..0xA2, in 0xB3..0xC1, 0xC3,
                in 0xD1..0xDC, 0xDF, 0xE0 -> 1
                else -> null
            }
        }
    }
}
