package com.apkpatcher.analyzer

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.File
import java.io.InputStream
import java.util.Locale
import java.util.zip.ZipFile

/**
 * Engine-specific scan reports for logic that ships outside dex and plain JS:
 *  - Unity IL2CPP: premium identifiers inside `global-metadata.dat`
 *  - Flutter: premium identifiers inside debug `kernel_blob.bin`
 *
 * Release Flutter `libapp.so` and Unity `libil2cpp.so` string hits are reported
 * by NativeResourceScanner with engine-specific patch steps; this scanner adds
 * the metadata / kernel evidence and tool workflow. All findings are manual-only.
 */
object EngineWorkflowScanner {
    private const val MAX_ZIP_ENTRIES = 6000
    private const val MAX_METADATA_BYTES = 64L * 1024 * 1024
    private const val MAX_KERNEL_BYTES = 24L * 1024 * 1024
    private const val MAX_STRING_CHARS = 160
    private const val MAX_TOKEN_MATCHES = 24
    private const val MAX_TOKENS_EVIDENCE = 5
    private const val MAX_FINDINGS = 4

    private const val UNITY_METADATA_PATH = "assets/bin/Data/Managed/Metadata/global-metadata.dat"
    private const val FLUTTER_KERNEL_PATH = "assets/flutter_assets/kernel_blob.bin"

    private val ENGINE_TOKEN = Regex(
        "(?i)(premium|isvip|vipuser|\\bvip\\b|subscri|licen[cs]e|entitlement|" +
            "paywall|purchase|purchas|\\btrial\\b|billing|in-?app|\\biap\\b|" +
            "unlock|removeads|remove_ads|ad-?free|ispro|proversion|pro_?unlock|" +
            "pro_?user|prouser|subscriber)"
    )

    private data class FoundEntry(
        val apk: File,
        val name: String,
        val size: Long
    )

    private data class MetadataHeader(
        val valid: Boolean,
        val version: Int
    )

    suspend fun scan(
        apks: List<File>,
        engine: AppProfile.Engine
    ): List<AnalysisResult> = withContext(Dispatchers.IO) {
        val findings = ArrayList<AnalysisResult>()
        try {
            when (engine) {
                AppProfile.Engine.UNITY_IL2CPP -> findings.addAll(scanUnityMetadata(apks))
                AppProfile.Engine.FLUTTER -> findings.addAll(scanFlutterKernel(apks))
                else -> Unit
            }
        } catch (t: CancellationException) {
            throw t
        } catch (_: Throwable) {
            // Engine scanning is best-effort and must never fail a scan.
        }
        findings
            .sortedWith(compareByDescending<AnalysisResult> { it.confidence })
            .take(MAX_FINDINGS)
    }

    // ---------------------------------------------------------------------
    // Unity IL2CPP metadata
    // ---------------------------------------------------------------------

    private suspend fun scanUnityMetadata(apks: List<File>): List<AnalysisResult> {
        val found = findEntry(apks) { name ->
            name == UNITY_METADATA_PATH ||
                (name.startsWith("assets/bin/Data/Managed/Metadata/") &&
                    name.endsWith("global-metadata.dat"))
        } ?: return emptyList()
        if (found.size <= 0 || found.size > MAX_METADATA_BYTES) return emptyList()
        currentCoroutineContext().ensureActive()

        val header = readMetadataHeader(found)
        val tokens = LinkedHashMap<String, String>()
        val read = try {
            ZipFile(found.apk).use { zip ->
                val entry = zip.getEntry(found.name)
                if (entry == null || entry.isDirectory || entry.size <= 0) {
                    false
                } else {
                    zip.getInputStream(entry).use { input ->
                        collectTokens(input, MAX_METADATA_BYTES, tokens)
                    }
                    true
                }
            }
        } catch (t: CancellationException) {
            throw t
        } catch (_: Throwable) {
            false
        }
        if (!read || tokens.isEmpty()) return emptyList()
        currentCoroutineContext().ensureActive()

        val selected = selectTokens(tokens)
        if (selected.isEmpty()) return emptyList()
        val quoted = selected.joinToString(", ") { "\"${it.take(60)}\"" }
        val headerNote = if (header.valid) {
            "metadata v${header.version}"
        } else {
            "non-standard/encrypted header"
        }
        val confidence = minOf(82, 58 + selected.size * 4)

        val evidence = ArrayList<String>()
        evidence.add("file: ${found.name} (${found.size} bytes)")
        evidence.add("header: $headerNote")
        for (token in selected) evidence.add("identifier: \"${token.take(100)}\"")

        val steps = ArrayList<String>()
        steps.add("Extract ${found.name} and lib/<abi>/libil2cpp.so, then run: Il2CppDumper.exe libil2cpp.so global-metadata.dat dump_out")
        steps.add("Search dump_out/dump.cs for the identifiers in Evidence ($quoted) to find the premium method/type.")
        steps.add("Open libil2cpp.so in Ghidra or IDA, apply dump_out/ghidra.py (or ida.py), and patch the method/branch to return true (ARM64: `mov w0, #1; ret`).")
        if (!header.valid) {
            steps.add("The metadata header is non-standard (encrypted or obfuscated), so Il2CppDumper may reject it. Try Zygisk-Il2CppDumper on a rooted test device or a runtime dump, then retry.")
        }
        steps.add("Keep 4 KB alignment for the modified .so, repack and re-sign the APK, uninstall the original app, install the patched copy and verify.")

        return listOf(
            AnalysisResult(
                type = AnalysisResult.Type.UNITY_METADATA,
                location = found.name,
                method = "IL2CPP metadata",
                confidence = confidence,
                description = "Unity IL2CPP metadata contains premium/license identifiers ($quoted). These names map to methods in dump.cs and native code in libil2cpp.so.",
                patchHint = "Run Il2CppDumper on libil2cpp.so + global-metadata.dat, then patch the matching method in libil2cpp.so using ghidra.py/ida.py.",
                className = "Unity IL2CPP",
                classType = "",
                methodSignature = "engine:unity:metadata",
                returnType = "",
                steps = steps,
                patchable = false,
                evidence = evidence
            )
        )
    }

    private fun readMetadataHeader(found: FoundEntry): MetadataHeader {
        return try {
            ZipFile(found.apk).use { zip ->
                val entry = zip.getEntry(found.name)
                if (entry == null || entry.isDirectory) {
                    MetadataHeader(false, 0)
                } else {
                    zip.getInputStream(entry).use { input ->
                        val header = ByteArray(8)
                        var total = 0
                        while (total < header.size) {
                            val n = input.read(header, total, header.size - total)
                            if (n < 0) break
                            total += n
                        }
                        if (total < header.size) {
                            MetadataHeader(false, 0)
                        } else {
                            val magic = readLeInt(header, 0)
                            val version = readLeInt(header, 4)
                            MetadataHeader(magic == 0xFAB11BAF.toInt(), version)
                        }
                    }
                }
            }
        } catch (_: Throwable) {
            MetadataHeader(false, 0)
        }
    }

    // ---------------------------------------------------------------------
    // Flutter debug kernel bundle
    // ---------------------------------------------------------------------

    private suspend fun scanFlutterKernel(apks: List<File>): List<AnalysisResult> {
        val found = findEntry(apks) { name ->
            name == FLUTTER_KERNEL_PATH ||
                (name.startsWith("assets/flutter_assets/") && name.endsWith("kernel_blob.bin"))
        } ?: return emptyList()
        if (found.size <= 0 || found.size > MAX_KERNEL_BYTES) return emptyList()
        currentCoroutineContext().ensureActive()

        val tokens = LinkedHashMap<String, String>()
        val read = try {
            ZipFile(found.apk).use { zip ->
                val entry = zip.getEntry(found.name)
                if (entry == null || entry.isDirectory || entry.size <= 0) {
                    false
                } else {
                    zip.getInputStream(entry).use { input ->
                        collectTokens(input, MAX_KERNEL_BYTES, tokens)
                    }
                    true
                }
            }
        } catch (t: CancellationException) {
            throw t
        } catch (_: Throwable) {
            false
        }
        if (!read || tokens.isEmpty()) return emptyList()
        currentCoroutineContext().ensureActive()

        val selected = selectTokens(tokens)
        if (selected.isEmpty()) return emptyList()
        val quoted = selected.joinToString(", ") { "\"${it.take(60)}\"" }
        val confidence = minOf(76, 56 + selected.size * 4)

        val evidence = ArrayList<String>()
        evidence.add("file: ${found.name} (${found.size} bytes)")
        evidence.add("kind: Dart kernel bundle (debug/profile build)")
        for (token in selected) evidence.add("identifier: \"${token.take(100)}\"")

        val steps = listOf(
            "kernel_blob.bin is a Dart kernel bundle from a debug/profile build and contains premium/license identifiers ($quoted).",
            "For release builds (or to patch the AOT snapshot), extract lib/arm64-v8a and recover Dart symbols with blutter: python3 blutter.py <extracted>/lib/arm64-v8a blutter_out",
            "Search blutter_out/asm and objs.txt for the identifiers in Evidence, locate the Dart getter/branch that returns the gate, then patch libapp.so (or use blutter_frida.js as a runtime hook).",
            "If this is a debug kernel build, patch the Dart source/kernel and rebuild the app; then repack, re-sign, uninstall the original app and install the patched copy."
        )

        return listOf(
            AnalysisResult(
                type = AnalysisResult.Type.FLUTTER_SNAPSHOT,
                location = found.name,
                method = "Dart kernel bundle",
                confidence = confidence,
                description = "Flutter debug kernel_blob.bin contains premium/license identifiers ($quoted). Use them to locate the Dart gate for both kernel and AOT builds.",
                patchHint = "Use blutter on lib/arm64-v8a/libapp.so to locate and patch the Dart method, or rebuild from patched Dart source for debug builds.",
                className = "Flutter",
                classType = "",
                methodSignature = "engine:flutter:kernel_blob",
                returnType = "",
                steps = steps,
                patchable = false,
                evidence = evidence
            )
        )
    }

    // ---------------------------------------------------------------------
    // Shared helpers
    // ---------------------------------------------------------------------

    private fun findEntry(
        apks: List<File>,
        matcher: (String) -> Boolean
    ): FoundEntry? {
        for (apk in apks) {
            var result: FoundEntry? = null
            try {
                ZipFile(apk).use { zip ->
                    val entries = zip.entries()
                    var inspected = 0
                    while (result == null && entries.hasMoreElements() && inspected < MAX_ZIP_ENTRIES) {
                        inspected++
                        val entry = entries.nextElement()
                        if (entry.isDirectory) continue
                        if (entry.size <= 0) continue
                        val name = entry.name
                        if (matcher(name)) {
                            result = FoundEntry(apk, name, entry.size)
                        }
                    }
                }
            } catch (_: Throwable) {
                // Try the next split APK.
            }
            if (result != null) return result
        }
        return null
    }

    private fun collectTokens(
        input: InputStream,
        maxBytes: Long,
        tokens: LinkedHashMap<String, String>
    ) {
        scanAscii(input, maxBytes) { text ->
            if (ENGINE_TOKEN.containsMatchIn(text)) {
                val key = text.lowercase(Locale.US)
                if (!tokens.containsKey(key) && tokens.size < MAX_TOKEN_MATCHES) {
                    tokens[key] = text.trim()
                }
            }
            tokens.size < MAX_TOKEN_MATCHES
        }
    }

    private fun selectTokens(tokens: LinkedHashMap<String, String>): List<String> =
        tokens.values
            .sortedWith(
                compareByDescending<String> { tokenScore(it) }
                    .thenByDescending { it.length }
            )
            .take(MAX_TOKENS_EVIDENCE)

    private fun tokenScore(raw: String): Int {
        val lower = raw.lowercase(Locale.US)
        var score = 0
        for (term in listOf("premium", "paywall", "subscription", "subscri")) {
            if (lower.contains(term)) score += 4
        }
        for (term in listOf("licen", "entitle", "purchase", "purchas", "vip")) {
            if (lower.contains(term)) score += 3
        }
        for (term in listOf("unlock", "trial", "pro", "ads", "billing")) {
            if (lower.contains(term)) score += 2
        }
        if (raw.length <= 40) score += 1
        return score
    }

    private fun scanAscii(
        input: InputStream,
        maxBytes: Long,
        onString: (String) -> Boolean
    ) {
        val buf = ByteArray(64 * 1024)
        val sb = StringBuilder()
        var total = 0L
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
                    if (sb.length < MAX_STRING_CHARS) sb.append(b.toChar())
                } else {
                    if (sb.length >= 4) {
                        if (!onString(sb.toString())) return
                    }
                    sb.setLength(0)
                }
            }
            total += n
        }
        if (sb.length >= 4) onString(sb.toString())
    }

    private fun readLeInt(buf: ByteArray, offset: Int): Int =
        (buf[offset].toInt() and 0xFF) or
            ((buf[offset + 1].toInt() and 0xFF) shl 8) or
            ((buf[offset + 2].toInt() and 0xFF) shl 16) or
            ((buf[offset + 3].toInt() and 0xFF) shl 24)
}
