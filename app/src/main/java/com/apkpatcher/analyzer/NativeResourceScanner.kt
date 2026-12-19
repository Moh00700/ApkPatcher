package com.apkpatcher.analyzer

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * Advisory scanner for gates that live outside dex and JavaScript:
 *  - native libraries (`lib/<abi>/` `.so` files) carrying premium/license strings
 *  - `resources.arsc` paywall / subscription / premium UI copy
 *
 * Findings are manual-only (patchable = false). They point to where the gate
 * is, but the dex auto-patcher cannot rewrite native code or binary resources.
 * Base APK and split APKs are scanned together so ABI/resource splits are covered.
 */
object NativeResourceScanner {
    private const val MAX_NATIVE_LIBS = 12
    private const val MAX_NATIVE_FINDINGS = 4
    private const val MAX_RESOURCE_FINDINGS = 4
    private const val MAX_NATIVE_FILE_BYTES = 64L * 1024 * 1024
    private const val MAX_NATIVE_TOTAL_BYTES = 128L * 1024 * 1024
    private const val MAX_RESOURCE_BYTES = 16L * 1024 * 1024
    private const val MAX_NATIVE_STRING_CHARS = 160
    private const val MAX_NATIVE_TOKENS = 6
    private const val MAX_NATIVE_TOKENS_EVIDENCE = 4
    private const val MAX_RESOURCE_CANDIDATES = 32
    private const val MAX_RESOURCE_TOKENS = 5
    private const val MAX_ZIP_ENTRIES = 6000

    private val NATIVE_LIB_PRIORITY = listOf(
        "il2cpp", "unity", "mono", "monosgen", "app", "main", "native",
        "game", "flutter", "godot", "react"
    )

    /**
     * Third-party SDK / engine runtime libraries. App logic libraries such as
     * libil2cpp.so, libapp.so (Flutter AOT) and custom lib*.so stay eligible.
     */
    private val NATIVE_VENDOR_LIB = Regex(
        "(?i)^lib(?:" +
            "firebase|appsflyer|adjust|onesignal|sentry|crashlytics|bugsnag|flurry|" +
            "facebook|fb|admob|gms|billing|unityads|applovin|ironsource|vungle|" +
            "chartboost|inmobi|tapjoy|adcolony|mopub|fyber|startapp|smaato|" +
            "mintegral|bytedance|pangle|tencent|alipay|wechat|amazon|airbnb|" +
            "okhttp|retrofit|sqlite|realm|segment|braze|mixpanel|amplitude|" +
            "clevertap|agora|ijk|ffmpeg|vlc|webrtc|tensorflow|mlkit|opencv|" +
            "zxing|opus|vpx|skia|c\\+\\+_shared|jnigraphics|flutter|hermes|reactnative|react|fbjni|jsc|" +
            "monochrome|unity|mono|monodroid|xamarin|assembly-store|assemblies|godot_android|cocos|expo" +
            ")"
    )

    private val NATIVE_TOKEN = Regex(
        "(?i)(premium|isvip|\\bvip\\b|subscription|subscri|licen[cs]e|" +
            "entitlement|paywall|purchase|purchas|\\btrial\\b|billing|" +
            "verifyreceipt|in-?app|prouser|proversion|pro_?unlock|unlockpro|" +
            "checklicense|verifylicense|\\bispro\\b|\\bhaspro\\b)"
    )

    private val RESOURCE_TOKEN = Regex(
        "(?i)(premium|\\bvip\\b|subscription|subscribe|paywall|restore purchase|" +
            "free trial|start trial|trial expired|\\bupgrade\\b|go pro|pro version|" +
            "\\bunlock\\b|remove ads|ad-?free|no ads|entitlement|licen[cs]e|purchase)"
    )

    private val RESOURCE_VENDOR = Regex(
        "(?i)(firebase|facebook|onesignal|appsflyer|adjust|sentry|crashlytics|" +
            "admob|billingclient|com\\.google|com\\.android|androidx\\.|okhttp|retrofit)"
    )

    private val URL_HINT = Regex("(?i)(https?://|www\\.)")

    private data class NativeCandidate(
        val apk: File,
        val entryName: String,
        val size: Long
    )

    private data class NativeToken(
        val text: String,
        val offset: Long
    )

    private data class ElfProgramHeader(
        val offset: Long,
        val vaddr: Long,
        val fileSize: Long
    )

    private data class ElfInfo(
        val label: String,
        val loads: List<ElfProgramHeader>,
        val imageBase: Long = loads.minOfOrNull { it.vaddr } ?: 0L
    ) {
        fun vaOf(fileOffset: Long): Long? {
            for (load in loads) {
                if (fileOffset >= load.offset && fileOffset < load.offset + load.fileSize) {
                    return load.vaddr + (fileOffset - load.offset)
                }
            }
            return null
        }

        /** Relative virtual address (VA minus the lowest PT_LOAD vaddr). */
        fun rvaOf(fileOffset: Long): Long? = vaOf(fileOffset)?.let { it - imageBase }
    }

    suspend fun scan(apk: File): List<AnalysisResult> = scan(listOf(apk))

    suspend fun scan(apks: List<File>): List<AnalysisResult> = withContext(Dispatchers.IO) {
        val findings = ArrayList<AnalysisResult>()
        try {
            val candidates = collectNativeCandidates(apks)
            currentCoroutineContext().ensureActive()
            findings.addAll(scanNativeLibraries(candidates))
            currentCoroutineContext().ensureActive()
            findings.addAll(scanResources(apks))
        } catch (t: CancellationException) {
            throw t
        } catch (_: Throwable) {
            // Native/resource scanning is best-effort and must never fail a scan.
        }
        findings
            .sortedWith(compareByDescending<AnalysisResult> { it.confidence })
            .take(MAX_NATIVE_FINDINGS + MAX_RESOURCE_FINDINGS)
    }

    // ---------------------------------------------------------------------
    // Native libraries
    // ---------------------------------------------------------------------

    private fun collectNativeCandidates(apks: List<File>): List<NativeCandidate> {
        val out = ArrayList<NativeCandidate>()
        for (apk in apks) {
            try {
                ZipFile(apk).use { zip ->
                    val entries = zip.entries()
                    var inspected = 0
                    while (entries.hasMoreElements() && inspected < MAX_ZIP_ENTRIES) {
                        inspected++
                        val entry = entries.nextElement()
                        if (entry.isDirectory) continue
                        val name = entry.name
                        if (!name.startsWith("lib/") || !name.endsWith(".so")) continue
                        if (isVendorNativeLibrary(name)) continue
                        if (entry.size <= 0 || entry.size > MAX_NATIVE_FILE_BYTES) continue
                        out.add(NativeCandidate(apk, name, entry.size))
                    }
                }
            } catch (_: Throwable) {
                // A broken split APK must not stop scanning the rest.
            }
        }
        return out
    }

    private fun isVendorNativeLibrary(entryName: String): Boolean {
        val base = entryName.substringAfterLast('/').lowercase(Locale.US)
        return NATIVE_VENDOR_LIB.containsMatchIn(base)
    }

    private suspend fun scanNativeLibraries(candidates: List<NativeCandidate>): List<AnalysisResult> {
        val out = ArrayList<AnalysisResult>()
        if (candidates.isEmpty()) return out

        val grouped = candidates.groupBy { it.entryName.substringAfterLast('/').lowercase(Locale.US) }
        val ordered = grouped.keys.sortedWith(
            compareBy<String> { libNamePriority(it) }
                .thenByDescending { base -> grouped[base]?.maxOfOrNull { it.size } ?: 0L }
        )

        var scannedLibs = 0
        var totalScanned = 0L
        for (base in ordered) {
            if (out.size >= MAX_NATIVE_FINDINGS || scannedLibs >= MAX_NATIVE_LIBS) break
            currentCoroutineContext().ensureActive()

            val variants = grouped[base] ?: continue
            val chosen = variants.sortedWith(
                compareBy<NativeCandidate> { abiPriority(it.entryName) }
                    .thenByDescending { it.size }
            ).firstOrNull { totalScanned + it.size <= MAX_NATIVE_TOTAL_BYTES } ?: continue

            totalScanned += chosen.size
            scannedLibs++
            val abis = variants.map { it.entryName.substringAfter('/').substringBefore('/') }
                .filter { it.isNotBlank() }
                .distinct()
            val finding = scanNativeLibrary(chosen, abis) ?: continue
            out.add(finding)
        }
        return out
    }

    private fun scanNativeLibrary(
        candidate: NativeCandidate,
        abis: List<String>
    ): AnalysisResult? {
        val tokens = LinkedHashMap<String, NativeToken>()
        var actualSize = candidate.size
        try {
            ZipFile(candidate.apk).use { zip ->
                val entry = zip.getEntry(candidate.entryName)
                if (entry != null && !entry.isDirectory &&
                    entry.size > 0 && entry.size <= MAX_NATIVE_FILE_BYTES
                ) {
                    actualSize = entry.size
                    zip.getInputStream(entry).use { input ->
                        scanAsciiStream(input, MAX_NATIVE_FILE_BYTES) { text, offset ->
                            if (NATIVE_TOKEN.containsMatchIn(text)) {
                                val key = text.lowercase(Locale.US)
                                if (!tokens.containsKey(key) && tokens.size < MAX_NATIVE_TOKENS) {
                                    tokens[key] = NativeToken(text.trim(), offset)
                                }
                            }
                            tokens.size < MAX_NATIVE_TOKENS
                        }
                    }
                }
            }
        } catch (_: Throwable) {
            return null
        }
        if (tokens.isEmpty()) return null

        val top = tokens.values.take(MAX_NATIVE_TOKENS_EVIDENCE)
        val quoted = top.joinToString(", ") { "\"${it.text.take(80)}\"" }
        val confidence = minOf(80, 60 + tokens.size * 3)
        val baseName = candidate.entryName.substringAfterLast('/')
        val elf = readElfInfo(candidate.apk, candidate.entryName)

        val evidence = ArrayList<String>()
        evidence.add("library: ${candidate.entryName} ($actualSize bytes)")
        if (abis.isNotEmpty()) evidence.add("ABIs: ${abis.joinToString(", ")}")
        if (elf != null) evidence.add("elf: ${elf.label}")
        for (token in top) {
            val va = elf?.vaOf(token.offset)
            val rva = elf?.rvaOf(token.offset)
            val where = if (va != null && rva != null) {
                "file 0x${token.offset.toString(16)} · RVA 0x${rva.toString(16)} · VA 0x${va.toString(16)}"
            } else {
                "file 0x${token.offset.toString(16)}"
            }
            evidence.add("string: \"${token.text.take(100)}\" @ $where")
        }

        val steps = ArrayList<String>()
        when (baseName) {
            "libapp.so" -> {
                steps.add("Flutter AOT app logic lives in libapp.so. Use blutter to recover Dart symbols: run `python3 blutter.py <extracted>/lib/arm64-v8a blutter_out` from the blutter repo (arm64 and recent Dart versions supported).")
                steps.add("Search blutter_out/objs.txt and blutter_out/asm for the strings in Evidence ($quoted) to find the Dart getter/branch that decides premium access.")
                steps.add("Patch the ARM64 instructions in libapp.so (or hook the method with the generated blutter_out/blutter_frida.js), and keep 4 KB alignment for the .so.")
                steps.add("Repack the APK, re-sign it, uninstall the original app and install the patched copy; verify the premium feature.")
            }
            "libil2cpp.so" -> {
                steps.add("Unity IL2CPP game logic lives in libil2cpp.so plus assets/bin/Data/Managed/Metadata/global-metadata.dat. Run `Il2CppDumper.exe libil2cpp.so global-metadata.dat dump_out`.")
                steps.add("Search dump_out/dump.cs for the strings in Evidence ($quoted) to find the premium method; open libil2cpp.so in Ghidra/IDA and apply dump_out/ghidra.py (or ida.py).")
                steps.add("Patch the method/branch to return true (ARM64: `mov w0, #1; ret`; Thumb: `movs r0, #1; bx lr`).")
                steps.add("If the metadata header is encrypted/obfuscated, try Zygisk-Il2CppDumper on a rooted test device, then retry Il2CppDumper.")
                steps.add("Repack the APK with 4 KB .so alignment, re-sign it, uninstall the original app and install the patched copy.")
            }
            else -> {
                steps.add("Extract the APK and open ${candidate.entryName} in Ghidra, IDA or radare2 (or run `strings` to reproduce the matches).")
                steps.add("Search for the strings in Evidence ($quoted) and follow their cross-references into the native function.")
                steps.add("Identify the function or branch that decides premium access and patch it (for example return true from an ARM64 helper: `mov w0, #1; ret`, or Thumb: `movs r0, #1; bx lr`).")
                steps.add("Repack the APK, keep 4 KB alignment for .so files, re-sign it, uninstall the original app and install the patched copy.")
            }
        }
        if (top.isNotEmpty()) {
            val locations = top.joinToString("; ") { token ->
                val va = elf?.vaOf(token.offset)
                val rva = elf?.rvaOf(token.offset)
                if (va != null && rva != null) {
                    "\"${token.text.take(40)}\" @ RVA 0x${rva.toString(16)} / VA 0x${va.toString(16)} (file 0x${token.offset.toString(16)})"
                } else {
                    "\"${token.text.take(40)}\" @ file 0x${token.offset.toString(16)}"
                }
            }
            steps.add(
                "Start from the matched string addresses: $locations. Use RVA as the offset in Ghidra/IDA (image base ${elf?.let { "0x${it.imageBase.toString(16)}" } ?: "unknown"}), VA when the loader report shows that base, and file offsets for hex or radare2 analysis."
            )
        }
        steps.add("Dex findings are still auto-patchable separately; this native gate is manual.")

        return AnalysisResult(
            type = AnalysisResult.Type.NATIVE_GATE,
            location = candidate.entryName,
            method = "native strings",
            confidence = confidence,
            description = "Native library contains premium/license strings ($quoted). The gate is compiled native code, so the dex auto-patcher cannot change it.${if (elf != null) " Detected ${elf.label}." else ""}",
            patchHint = "Locate the functions referencing these strings in Ghidra/IDA/radare2 and patch the branch or return value, then re-sign.",
            className = "Native",
            classType = "",
            methodSignature = "native:$baseName",
            returnType = "",
            steps = steps,
            patchable = false,
            evidence = evidence
        )
    }

    private fun readElfInfo(apk: File, entryName: String): ElfInfo? {
        return try {
            ZipFile(apk).use { zip ->
                val entry = zip.getEntry(entryName) ?: return null
                if (entry.size < 52 || entry.size > MAX_NATIVE_FILE_BYTES) return null
                val headerLen = minOf(entry.size, 64L).toInt()
                val header = readEntryRange(zip, entry, 0, headerLen) ?: return null
                if (header.size < 52) return null
                if (header[0] != 0x7F.toByte() || header[1] != 'E'.code.toByte() ||
                    header[2] != 'L'.code.toByte() || header[3] != 'F'.code.toByte()
                ) return null
                val cls = header[4].toInt() and 0xFF
                val data = header[5].toInt() and 0xFF
                if (cls != 1 && cls != 2) return null
                if (data != 1 && data != 2) return null
                val is64 = cls == 2
                val le = data == 1
                if (is64 && header.size < 64) return null
                val machine = u16At(header, 18, le)
                val phoff = if (is64) u64At(header, 32, le) else u32At(header, 28, le)
                val phentsize = if (is64) u16At(header, 54, le) else u16At(header, 42, le)
                val phnum = if (is64) u16At(header, 56, le) else u16At(header, 44, le)
                val minEnt = if (is64) 56 else 32
                if (phnum !in 0..256 || phentsize !in minEnt..128) return null
                val tableBytes = phnum.toLong() * phentsize.toLong()
                if (phoff < 0 || tableBytes > 1024L * 1024 || phoff + tableBytes > entry.size) return null
                val table = readEntryRange(zip, entry, phoff, tableBytes.toInt()) ?: ByteArray(0)
                val loads = ArrayList<ElfProgramHeader>()
                for (i in 0 until phnum) {
                    val p = i * phentsize
                    if (p + minEnt > table.size) break
                    if (u32At(table, p, le) != 1L) continue
                    val pOffset: Long
                    val pVaddr: Long
                    val pFilesz: Long
                    if (is64) {
                        pOffset = u64At(table, p + 8, le)
                        pVaddr = u64At(table, p + 16, le)
                        pFilesz = u64At(table, p + 32, le)
                    } else {
                        pOffset = u32At(table, p + 4, le)
                        pVaddr = u32At(table, p + 8, le)
                        pFilesz = u32At(table, p + 16, le)
                    }
                    if (pOffset >= 0 && pFilesz > 0 && pOffset < entry.size) {
                        loads.add(
                            ElfProgramHeader(
                                offset = pOffset,
                                vaddr = pVaddr,
                                fileSize = minOf(pFilesz, entry.size - pOffset)
                            )
                        )
                    }
                }
                val arch = when (machine) {
                    0x28 -> "ARM"
                    0xB7 -> "AArch64"
                    0x3E -> "x86-64"
                    0x03 -> "x86"
                    0xF3 -> "RISC-V"
                    else -> "machine 0x${machine.toString(16)}"
                }
                val label = "$arch ${if (is64) "64-bit" else "32-bit"} " +
                    "${if (le) "little-endian" else "big-endian"} · " +
                    (if (loads.isEmpty()) "no PT_LOAD segments" else "${loads.size} PT_LOAD segment(s)")
                ElfInfo(label, loads)
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun readEntryRange(zip: ZipFile, entry: ZipEntry, offset: Long, length: Int): ByteArray? {
        if (offset < 0 || length < 0 || offset + length > entry.size) return null
        zip.getInputStream(entry).use { input ->
            var skipped = 0L
            while (skipped < offset) {
                val n = input.skip(offset - skipped)
                if (n <= 0) return null
                skipped += n
            }
            val out = ByteArray(length)
            var read = 0
            while (read < length) {
                val n = input.read(out, read, length - read)
                if (n < 0) break
                read += n
            }
            return if (read == length) out else out.copyOf(read)
        }
    }

    private fun u16At(data: ByteArray, offset: Int, le: Boolean): Int {
        if (offset < 0 || offset + 2 > data.size) return 0
        val a = data[offset].toInt() and 0xFF
        val b = data[offset + 1].toInt() and 0xFF
        return if (le) a or (b shl 8) else (a shl 8) or b
    }

    private fun u32At(data: ByteArray, offset: Int, le: Boolean): Long {
        if (offset < 0 || offset + 4 > data.size) return 0L
        val b0 = (data[offset].toLong() and 0xFFL)
        val b1 = (data[offset + 1].toLong() and 0xFFL)
        val b2 = (data[offset + 2].toLong() and 0xFFL)
        val b3 = (data[offset + 3].toLong() and 0xFFL)
        return if (le) b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)
        else (b0 shl 24) or (b1 shl 16) or (b2 shl 8) or b3
    }

    private fun u64At(data: ByteArray, offset: Int, le: Boolean): Long {
        if (offset < 0 || offset + 8 > data.size) return 0L
        var value = 0L
        for (i in 0 until 8) {
            val b = data[offset + (if (le) i else 7 - i)].toLong() and 0xFFL
            value = value or (b shl (8 * i))
        }
        return value
    }

    private fun libNamePriority(base: String): Int {
        val lower = base.lowercase(Locale.US)
        return if (NATIVE_LIB_PRIORITY.any { lower.contains(it) }) 0 else 1
    }

    private fun abiPriority(entryName: String): Int {
        val abi = entryName.split('/').getOrNull(1) ?: ""
        return when (abi) {
            "arm64-v8a" -> 0
            "armeabi-v7a" -> 1
            "x86_64" -> 2
            "x86" -> 3
            else -> 4
        }
    }

    private fun scanAsciiStream(
        input: InputStream,
        maxBytes: Long,
        onString: (String, Long) -> Boolean
    ) {
        val buf = ByteArray(64 * 1024)
        val sb = StringBuilder()
        var total = 0L
        var stringStart = -1L
        while (total < maxBytes) {
            val want = minOf(buf.size.toLong(), maxBytes - total).toInt()
            val n = try {
                input.read(buf, 0, want)
            } catch (_: Throwable) {
                break
            }
            if (n < 0) break
            for (i in 0 until n) {
                val b = buf[i].toInt() and 0xFF
                if (b in 0x20..0x7E) {
                    if (sb.isEmpty()) stringStart = total + i
                    if (sb.length < MAX_NATIVE_STRING_CHARS) sb.append(b.toChar())
                } else {
                    if (sb.length >= 4) {
                        if (!onString(sb.toString(), stringStart)) return
                    }
                    sb.setLength(0)
                    stringStart = -1L
                }
            }
            total += n
        }
        if (sb.length >= 4 && stringStart >= 0) onString(sb.toString(), stringStart)
    }

    // ---------------------------------------------------------------------
    // resources.arsc
    // ---------------------------------------------------------------------

    private suspend fun scanResources(apks: List<File>): List<AnalysisResult> {
        var chosenApk: File? = null
        var chosenSize = 0L
        for (apk in apks) {
            currentCoroutineContext().ensureActive()
            try {
                ZipFile(apk).use { zip ->
                    val entry = zip.getEntry("resources.arsc")
                    if (entry != null && !entry.isDirectory &&
                        entry.size > 0 && entry.size <= MAX_RESOURCE_BYTES &&
                        entry.size > chosenSize
                    ) {
                        chosenApk = apk
                        chosenSize = entry.size
                    }
                }
            } catch (t: CancellationException) {
                throw t
            } catch (_: Throwable) {
                // Skip unreadable splits.
            }
        }
        val apk = chosenApk ?: return emptyList()
        currentCoroutineContext().ensureActive()

        val data: ByteArray? = try {
            ZipFile(apk).use { zip ->
                val entry = zip.getEntry("resources.arsc")
                if (entry == null || entry.isDirectory ||
                    entry.size <= 0 || entry.size > MAX_RESOURCE_BYTES
                ) {
                    null
                } else {
                    zip.getInputStream(entry).use { input ->
                        readLimited(input, MAX_RESOURCE_BYTES)
                    }
                }
            }
        } catch (t: CancellationException) {
            throw t
        } catch (_: Throwable) {
            null
        }
        if (data == null || data.isEmpty()) return emptyList()

        val hits = LinkedHashMap<String, String>()
        collectAsciiResourceStrings(data, hits)
        collectUtf16ResourceStrings(data, hits)
        if (hits.isEmpty()) return emptyList()

        val chosen = hits.values
            .sortedWith(
                compareByDescending<String> { resourceScore(it) }
                    .thenByDescending { it.contains(' ') }
                    .thenBy { it.length }
            )
            .take(MAX_RESOURCE_TOKENS)

        val quoted = chosen.joinToString("; ") { "\"${it.take(60)}\"" }
        val confidence = minOf(78, 54 + chosen.size * 4)
        val evidence = ArrayList<String>()
        evidence.add("entry: resources.arsc (${data.size} bytes)")
        for (s in chosen) evidence.add("resource string: \"${s.take(100)}\"")

        val steps = listOf(
            "Decode the resources: `apktool d app.apk` (or open in jadx) and search res/values/strings.xml for the strings in Evidence ($quoted).",
            "Find where each string is used with jadx resource-id search or apktool references. That reveals the paywall activity/fragment and the condition showing it.",
            "Trace the condition back to its boolean/entitlement gate (premium getter, prefs, billing, remote config) and patch that gate — changing text alone does not unlock access.",
            "If the real gate lives in native code or Hermes, follow the corresponding finding or engine notes; the dex auto-patcher cannot rewrite resources.",
            "Rebuild and re-sign the APK, uninstall the original app, install the patched copy and verify the premium feature."
        )

        return listOf(
            AnalysisResult(
                type = AnalysisResult.Type.RESOURCE_GATE,
                location = "resources.arsc",
                method = "resource strings",
                confidence = confidence,
                description = "resources.arsc contains paywall/premium copy ($quoted). This shows how the premium screen is worded; locate the boolean/entitlement check that controls it.",
                patchHint = "Decode resources with apktool/jadx, find the paywall screen using these strings, then patch the gate method/branch that controls access.",
                className = "Resources",
                classType = "",
                methodSignature = "asset:resources.arsc",
                returnType = "",
                steps = steps,
                patchable = false,
                evidence = evidence
            )
        )
    }

    private fun collectAsciiResourceStrings(data: ByteArray, hits: LinkedHashMap<String, String>) {
        val sb = StringBuilder()
        for (b in data) {
            val c = b.toInt() and 0xFF
            if (c in 0x20..0x7E) {
                if (sb.length < MAX_NATIVE_STRING_CHARS) sb.append(c.toChar())
            } else {
                if (hits.size >= MAX_RESOURCE_CANDIDATES) return
                if (sb.length >= 4) considerResourceString(sb.toString(), hits)
                sb.setLength(0)
            }
        }
        if (sb.length >= 4) considerResourceString(sb.toString(), hits)
    }

    private fun collectUtf16ResourceStrings(data: ByteArray, hits: LinkedHashMap<String, String>) {
        val sb = StringBuilder()
        var i = 0
        while (i + 1 < data.size) {
            if (hits.size >= MAX_RESOURCE_CANDIDATES) return
            val lo = data[i].toInt() and 0xFF
            val hi = data[i + 1].toInt() and 0xFF
            if (hi == 0 && lo in 0x20..0x7E) {
                if (sb.length < MAX_NATIVE_STRING_CHARS) sb.append(lo.toChar())
                i += 2
            } else {
                if (sb.length >= 4) considerResourceString(sb.toString(), hits)
                sb.setLength(0)
                i += 1
            }
        }
        if (sb.length >= 4) considerResourceString(sb.toString(), hits)
    }

    private fun considerResourceString(raw: String, hits: LinkedHashMap<String, String>) {
        if (hits.size >= MAX_RESOURCE_CANDIDATES) return
        val s = raw.trim()
        if (s.length !in 4..90) return
        if (!RESOURCE_TOKEN.containsMatchIn(s)) return
        val lower = s.lowercase(Locale.US)
        if (URL_HINT.containsMatchIn(s)) return
        if (RESOURCE_VENDOR.containsMatchIn(lower)) return
        if (lower.startsWith("com.") || lower.startsWith("android.") ||
            lower.startsWith("androidx.") || lower.startsWith("org.") ||
            lower.startsWith("io.")
        ) return
        if (!hits.containsKey(lower)) hits[lower] = s
    }

    private fun resourceScore(s: String): Int {
        val lower = s.lowercase(Locale.US)
        var score = 0
        for (term in listOf(
            "premium", "vip", "subscription", "subscribe", "paywall", "restore",
            "upgrade", "unlock", "trial", "entitle", "license", "purchase"
        )) {
            if (lower.contains(term)) score++
        }
        if (lower.contains("go pro") || lower.contains("pro version")) score += 2
        if (lower.contains("remove ads") || lower.contains("no ads") ||
            lower.contains("ad-free") || lower.contains("adfree")
        ) score += 2
        if (s.contains(' ')) score += 2
        return score
    }

    private fun readLimited(input: InputStream, max: Long): ByteArray? {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(32 * 1024)
        var total = 0L
        while (true) {
            val read = input.read(buf)
            if (read < 0) break
            total += read
            if (total > max) return null
            out.write(buf, 0, read)
        }
        return out.toByteArray()
    }
}
