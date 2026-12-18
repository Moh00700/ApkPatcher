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
        val tokens = LinkedHashMap<String, String>()
        var actualSize = candidate.size
        try {
            ZipFile(candidate.apk).use { zip ->
                val entry = zip.getEntry(candidate.entryName)
                if (entry != null && !entry.isDirectory &&
                    entry.size > 0 && entry.size <= MAX_NATIVE_FILE_BYTES
                ) {
                    actualSize = entry.size
                    zip.getInputStream(entry).use { input ->
                        scanAsciiStream(input, MAX_NATIVE_FILE_BYTES) { text ->
                            if (NATIVE_TOKEN.containsMatchIn(text)) {
                                val key = text.lowercase(Locale.US)
                                if (!tokens.containsKey(key) && tokens.size < MAX_NATIVE_TOKENS) {
                                    tokens[key] = text.trim()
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
        val quoted = top.joinToString(", ") { "\"${it.take(80)}\"" }
        val confidence = minOf(80, 60 + tokens.size * 3)
        val baseName = candidate.entryName.substringAfterLast('/')

        val evidence = ArrayList<String>()
        evidence.add("library: ${candidate.entryName} ($actualSize bytes)")
        if (abis.isNotEmpty()) evidence.add("ABIs: ${abis.joinToString(", ")}")
        for (token in top) evidence.add("string: \"${token.take(100)}\"")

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
        steps.add("Dex findings are still auto-patchable separately; this native gate is manual.")

        return AnalysisResult(
            type = AnalysisResult.Type.NATIVE_GATE,
            location = candidate.entryName,
            method = "native strings",
            confidence = confidence,
            description = "Native library contains premium/license strings ($quoted). The gate is compiled native code, so the dex auto-patcher cannot change it.",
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
                    if (sb.length < MAX_NATIVE_STRING_CHARS) sb.append(b.toChar())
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
