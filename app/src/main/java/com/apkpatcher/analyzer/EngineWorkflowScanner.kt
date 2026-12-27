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
 * Engine-specific scan reports for logic that ships outside dex and plain JS:
 *  - Unity IL2CPP: premium identifiers inside `global-metadata.dat`
 *  - Flutter: premium identifiers inside debug `kernel_blob.bin`
 *  - Unity Mono: boolean premium gate methods inside plain managed DLLs
 *    (AUTO-PATCH rewrites the IL body to return true)
 *  - Xamarin/.NET: boolean premium gate methods inside plain app DLLs
 *    (AUTO-PATCH rewrites the IL body to return true) plus identifier
 *    evidence for assembly stores, which stay manual-only
 *  - Godot: premium identifiers inside PCK archives / `project.binary`
 *  - Unreal: cooked-data .pak / IoStore (.utoc/.ucas) archives
 *
 * Release Flutter `libapp.so` and Unity `libil2cpp.so` string hits are reported
 * by NativeResourceScanner with engine-specific patch steps; this scanner adds
 * the metadata / kernel / managed assembly / PCK evidence and tool workflow.
 * Non-plain-.NET findings are manual-only.
 */
object EngineWorkflowScanner {
    private const val MAX_ZIP_ENTRIES = 20000
    private const val MAX_METADATA_BYTES = 64L * 1024 * 1024
    private const val MAX_KERNEL_BYTES = 24L * 1024 * 1024
    private const val MAX_ASSEMBLY_FILE_BYTES = 48L * 1024 * 1024
    private const val MAX_ASSEMBLY_TOTAL_BYTES = 96L * 1024 * 1024
    private const val MAX_PCK_BYTES = 64L * 1024 * 1024
    private const val MAX_STRING_CHARS = 160
    private const val MAX_TOKEN_MATCHES = 24
    private const val MAX_TOKENS_EVIDENCE = 5
    private const val MAX_SCRIPT_PATHS = 4
    private const val MAX_XAMARIN_ENTRIES = 1024
    private const val MAX_XAMARIN_TARGETS = 3
    private const val MAX_GODOT_PACKS = 2
    private const val MAX_UNREAL_PACKS = 2
    private const val MAX_LUA_TARGETS = 4
    private const val MAX_LUA_FILE_BYTES = 16L * 1024 * 1024
    private const val MAX_FINDINGS = 4

    private const val UNITY_METADATA_PATH = "assets/bin/Data/Managed/Metadata/global-metadata.dat"
    private const val FLUTTER_KERNEL_PATH = "assets/flutter_assets/kernel_blob.bin"
    private const val GODOT_PROJECT_PATH = "assets/project.binary"

    private val ENGINE_TOKEN = Regex(
        "(?i)(premium|isvip|vipuser|\\bvip\\b|subscri|licen[cs]e|entitlement|" +
            "paywall|purchase|purchas|\\btrial\\b|billing|in-?app|\\biap\\b|" +
            "unlock|removeads|remove_ads|ad-?free|ispro|proversion|pro_?unlock|" +
            "pro_?user|prouser|subscriber)"
    )

    /** Lua scripts (LÖVE / Cocos2d-x / Solar2D): camelCase and snake_case gate names. */
    private val LUA_TOKEN = Regex(
        "(?i)(is_?premium|is_?pro\\b|is_?vip\\b|is_?subscribed|is_?purchased|" +
            "is_?licensed|is_?entitled|is_?trial|has_?premium|has_?pro\\b|has_?vip\\b|" +
            "has_?subscription|has_?entitlement|premium_?user|pro_?user|vip_?user|" +
            "premium_?unlocked|pro_?unlocked|remove_?ads|ad_?free|no_?ads|" +
            "paywall|subscri|entitlement|purchase|in[-_]?app|iap_?init|iap_?purchase|" +
            "sdkbox|plugin\\.iap|storekit|inapppurchase)"
    )

    /** Managed .NET assemblies: avoid bare "license" (System.ComponentModel.LicenseManager etc.). */
    private val MANAGED_TOKEN = Regex(
        "(?i)(premium|is_?vip|vip_?user|\\bvip\\b|subscri|entitlement|paywall|" +
            "purchase|purchas|in[-_]?app|\\biap\\b|remove[_ ]?ads|ad[-_]?free|" +
            "is_?pro|has_?pro|pro[_]?version|pro[_]?unlock|pro[_]?user|prouser|" +
            "subscriber|check_?licen[cs]e|verify_?licen[cs]e|licen[cs]e_?key|billing)"
    )

    private data class FoundEntry(
        val apk: File,
        val name: String,
        val size: Long
    )

    private data class GodotEvidence(
        val tokens: LinkedHashMap<String, String>,
        val scripts: LinkedHashSet<String>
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
                AppProfile.Engine.UNITY_MONO -> findings.addAll(
                    scanManagedAssemblies(
                        apks = apks,
                        prefix = "assets/bin/Data/Managed/",
                        engineLabel = "Unity Mono",
                        signaturePrefix = "engine:unity:mono:"
                    )
                )
                AppProfile.Engine.FLUTTER -> findings.addAll(scanFlutterKernel(apks))
                AppProfile.Engine.XAMARIN -> findings.addAll(scanXamarinAssemblies(apks))
                AppProfile.Engine.GODOT -> findings.addAll(scanGodotPacks(apks))
                AppProfile.Engine.UNREAL -> findings.addAll(scanUnrealPaks(apks))
                AppProfile.Engine.LUA -> findings.addAll(scanLuaBytecode(apks))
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

    /** True when the entry starts with Lua (ESC 'L' 'u' 'a') or LuaJIT (ESC 'L' 'J') bytecode magic. */
    private fun hasLuaBytecodeMagic(found: FoundEntry): Boolean {
        return try {
            ZipFile(found.apk).use { zip ->
                val entry = zip.getEntry(found.name) ?: return false
                if (entry.isDirectory || entry.size < 2) return false
                zip.getInputStream(entry).use { input ->
                    val head = ByteArray(2)
                    var total = 0
                    while (total < head.size) {
                        val n = input.read(head, total, head.size - total)
                        if (n < 0) break
                        total += n
                    }
                    total == head.size &&
                        (head[0].toInt() and 0xFF) == 0x1B &&
                        (head[1].toInt() and 0xFF) == 0x4C
                }
            }
        } catch (_: Throwable) {
            false
        }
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
    // Xamarin / .NET managed assemblies
    // ---------------------------------------------------------------------

    private suspend fun scanXamarinAssemblies(apks: List<File>): List<AnalysisResult> {
        val entries = collectEntries(apks, MAX_XAMARIN_ENTRIES) { name ->
            val lower = name.lowercase(Locale.US)
            val base = name.substringAfterLast('/').lowercase(Locale.US)
            ((name.startsWith("assemblies/") || name.startsWith("assets/assemblies/")) &&
                (lower.endsWith(".dll") || lower.endsWith(".blob"))) ||
                (name.startsWith("lib/") &&
                    (base == "libassembly-store.so" ||
                        (base.startsWith("libassemblies.") && base.endsWith(".blob.so"))))
        }
        if (entries.isEmpty()) return emptyList()

        val appDlls = entries
            .filter {
                it.name.lowercase(Locale.US).endsWith(".dll") &&
                    !isFrameworkManagedAssembly(it.name)
            }
            .sortedByDescending { it.size }
        val stores = entries
            .filter { !it.name.lowercase(Locale.US).endsWith(".dll") }
            .sortedWith(compareBy<FoundEntry> { storeRank(it.name) }.thenByDescending { it.size })

        // Prefer plain app DLLs when present; the store would only duplicate their contents.
        val targets = if (appDlls.isNotEmpty()) {
            appDlls.take(MAX_XAMARIN_TARGETS)
        } else {
            stores.take(MAX_XAMARIN_TARGETS)
        }
        if (targets.isEmpty()) return emptyList()

        val findings = ArrayList<AnalysisResult>()
        var budget = MAX_ASSEMBLY_TOTAL_BYTES
        for (target in targets) {
            if (budget <= 0) break
            currentCoroutineContext().ensureActive()
            if (target.size <= 0 || target.size > MAX_ASSEMBLY_FILE_BYTES) continue
            val limit = minOf(target.size, MAX_ASSEMBLY_FILE_BYTES, budget)
            val isStore = !target.name.lowercase(Locale.US).endsWith(".dll")
            if (!isStore) {
                val raw = readEntryBytes(target, limit)
                if (raw != null) {
                    val inspection = DotNetAssemblyPatcher.inspect(raw)
                    if (inspection.valid && inspection.candidates.isNotEmpty()) {
                        budget -= limit
                        findings.addAll(
                            managedAssemblyFindings(
                                found = target,
                                inspection = inspection,
                                engineLabel = "Xamarin .NET",
                                signature = "engine:xamarin:assembly:${target.name}"
                            )
                        )
                        continue
                    }
                }
            }
            val tokens = readTokens(target, limit, MANAGED_TOKEN) ?: continue
            budget -= limit
            if (tokens.isEmpty()) continue

            val selected = selectTokens(tokens)
            if (selected.isEmpty()) continue
            val quoted = selected.joinToString(", ") { "\"${it.take(60)}\"" }
            val kind = if (isStore) "assembly store" else "managed assembly"
            val confidence = minOf(if (isStore) 76 else 82, (if (isStore) 50 else 58) + selected.size * 4)

            val evidence = ArrayList<String>()
            evidence.add("file: ${target.name} (${target.size} bytes)")
            evidence.add("kind: $kind")
            if (isStore) {
                evidence.add("contains: packed .NET DLLs")
            } else {
                evidence.add("assembly: ${target.name.substringAfterLast('/')}")
            }
            for (token in selected) evidence.add("identifier: \"${token.take(100)}\"")

            val steps = ArrayList<String>()
            steps.add("Extract the assemblies from the APK: `unzip app.apk 'assemblies/*' -d extracted` (or `apktool d app.apk -o decoded`).")
            if (isStore) {
                steps.add("Unpack the store with pyxamstore: place assemblies.blob and assemblies.manifest together and run `pyxamstore unpack` (LZ4/XALZ entries are decompressed automatically). For MAUI 8+/9+ run `pyxamstore '${target.name}' -u -o dlls`.")
                steps.add("Open the app DLL (skip System.*/Mono.*/Xamarin.* dependencies) in dnSpy, ILSpy or `ilspycmd`.")
            } else {
                steps.add("Open ${target.name} in dnSpy, ILSpy or `ilspycmd`.")
            }
            steps.add("Search for the identifiers in Evidence ($quoted) to locate the premium/entitlement method or boolean flag.")
            steps.add("Patch the gate method to return true (or set the premium flag) in dnSpy and save the modified module.")
            if (isStore) {
                steps.add("Repack the store with `pyxamstore pack` from the assemblies.json directory (newer fork: `-p -o <out>`), then replace the original blob/manifest or libassemblies blob preserving exact file names.")
            } else {
                steps.add("Replace the modified DLL inside a copy of the APK, keeping the original entry path.")
            }
            steps.add("If lib/<abi>/libaot-*.so Mono AOT libraries are present, patching IL alone may not change execution; test with AOT disabled, patch the AOT code, or hook Mono (frida-mono-api) on a device you own.")
            steps.add("Repack, zipalign and re-sign the APK, uninstall the original app (signatures differ), install the patched copy and verify the premium feature.")

            findings.add(
                AnalysisResult(
                    type = AnalysisResult.Type.XAMARIN_ASSEMBLY,
                    location = target.name,
                    method = if (isStore) "Assembly store" else "Managed assembly",
                    confidence = confidence,
                    description = "Xamarin/.NET $kind contains premium/license identifiers ($quoted). Managed code is not in dex; patch the DLL with dnSpy/ILSpy or unpack the store with pyxamstore.",
                    patchHint = if (isStore) {
                        "Unpack the assembly store with pyxamstore, patch the app DLL, repack the store, repack and re-sign the APK."
                    } else {
                        "Open the DLL in dnSpy/ILSpy, force the gate method/flag to true, repack and re-sign the APK."
                    },
                    className = "Xamarin .NET",
                    classType = "",
                    methodSignature = "engine:xamarin:assembly:${target.name}",
                    returnType = "",
                    steps = steps,
                    patchable = false,
                    evidence = evidence
                )
            )
        }
        return findings
    }

    // ---------------------------------------------------------------------
    // Unity Mono / plain managed assemblies
    // ---------------------------------------------------------------------

    private suspend fun scanManagedAssemblies(
        apks: List<File>,
        prefix: String,
        engineLabel: String,
        signaturePrefix: String
    ): List<AnalysisResult> {
        val entries = collectEntries(apks, 512) { name ->
            name.startsWith(prefix) &&
                name.lowercase(Locale.US).endsWith(".dll") &&
                !isFrameworkManagedAssembly(name)
        }
        if (entries.isEmpty()) return emptyList()
        val targets = entries
            .sortedWith(
                compareBy<FoundEntry> { e ->
                    val base = e.name.substringAfterLast('/')
                    val inPlugins = e.name.contains("/Plugins/", ignoreCase = true)
                    when {
                        base.equals("Assembly-CSharp.dll", ignoreCase = true) ||
                            base.startsWith("Assembly-CSharp", ignoreCase = true) -> 0
                        !inPlugins -> 1
                        else -> 2
                    }
                }.thenByDescending { it.size }
            )
            .take(MAX_XAMARIN_TARGETS)

        val findings = ArrayList<AnalysisResult>()
        var budget = MAX_ASSEMBLY_TOTAL_BYTES
        for (target in targets) {
            if (budget <= 0) break
            currentCoroutineContext().ensureActive()
            if (target.size <= 0 || target.size > MAX_ASSEMBLY_FILE_BYTES) continue
            val limit = minOf(target.size, MAX_ASSEMBLY_FILE_BYTES, budget)
            val raw = readEntryBytes(target, limit) ?: continue
            budget -= limit
            val inspection = DotNetAssemblyPatcher.inspect(raw)
            if (!inspection.valid || inspection.candidates.isEmpty()) continue
            findings.addAll(
                managedAssemblyFindings(
                    found = target,
                    inspection = inspection,
                    engineLabel = engineLabel,
                    signature = "$signaturePrefix${target.name}"
                )
            )
        }
        return findings
    }

    /**
     * One finding per candidate gate method, so the Patch tab can select
     * individual methods. Each finding's signature carries the method token
     * (`#0x06000012`), which the patcher passes back to
     * [DotNetAssemblyPatcher.patch] as the allowed-token set for the assembly;
     * unselected candidates keep their original IL bodies.
     */
    private fun managedAssemblyFindings(
        found: FoundEntry,
        inspection: DotNetAssemblyPatcher.Inspection,
        engineLabel: String,
        signature: String
    ): List<AnalysisResult> {
        val candidates = inspection.candidates
        val confidence = minOf(88, 66 + candidates.size * 4)
        return candidates.map { c ->
            val evidence = ArrayList<String>()
            evidence.add("file: ${found.name} (${found.size} bytes)")
            evidence.add("kind: managed .NET assembly")
            evidence.add("methods: ${inspection.detail}")
            evidence.add("gate: ${c.label}() — ${c.reason}")
            evidence.add("token: 0x${c.token.toString(16)}")

            val steps = ArrayList<String>()
            steps.add("AUTO-PATCH rewrites only ${c.label}() in ${found.name} to return true at the IL level (ldc.i4.1; ret) when this finding is selected; other candidate methods are left untouched unless selected individually.")
            steps.add("Review ${c.label}() in dnSpy, ILSpy or ilspycmd first; confirm it guards the premium/VIP feature you want to unlock.")
            steps.add("Select this finding in the Patch tab and tap Patch app. Only this method's IL body is rewritten, written back at the same entry path, then the APK is re-signed and verified.")
            steps.add("If the gate is not a simple boolean method, or the app ships Mono AOT libraries, patch the DLL manually in dnSpy/ILSpy, replace it at the same path and re-sign.")
            steps.add("Uninstall the original app (signatures differ), install the patched APK and verify the premium feature.")

            AnalysisResult(
                type = AnalysisResult.Type.XAMARIN_ASSEMBLY,
                location = "${found.name}: ${c.label}()",
                method = c.name,
                confidence = confidence,
                description = "$engineLabel assembly ${found.name.substringAfterLast('/')} gate ${c.label}(): ${c.reason}. Force this method only to return true in IL.",
                patchHint = "Force ${c.label}() to return true in ${found.name} (AUTO-PATCH rewrites only this method's IL body), repack and re-sign the APK.",
                className = engineLabel,
                classType = "",
                methodSignature = "$signature#0x${c.token.toString(16)}",
                returnType = "bool",
                steps = steps,
                patchable = true,
                autoSelect = true,
                evidence = evidence,
                assetPath = found.name,
                assetToken = c.name,
                patchEngine = DotNetAssemblyPatcher.PATCH_ENGINE
            )
        }
    }

    private fun readEntryBytes(found: FoundEntry, limit: Long): ByteArray? {
        return try {
            ZipFile(found.apk).use { zip ->
                val entry = zip.getEntry(found.name) ?: return null
                if (entry.isDirectory || entry.size <= 0) return null
                zip.getInputStream(entry).use { input ->
                    val out = ByteArrayOutputStream(minOf(entry.size, limit).coerceIn(0L, 8L * 1024 * 1024).toInt())
                    val buf = ByteArray(64 * 1024)
                    var total = 0L
                    while (total < limit) {
                        val want = minOf(buf.size.toLong(), limit - total).toInt()
                        val n = input.read(buf, 0, want)
                        if (n < 0) break
                        out.write(buf, 0, n)
                        total += n
                    }
                    out.toByteArray()
                }
            }
        } catch (t: CancellationException) {
            throw t
        } catch (_: Throwable) {
            null
        }
    }

    // ---------------------------------------------------------------------
    // Godot PCK / project.binary
    // ---------------------------------------------------------------------

    private suspend fun scanGodotPacks(apks: List<File>): List<AnalysisResult> {
        val entries = collectEntries(apks, MAX_GODOT_PACKS + 2) { name ->
            name == GODOT_PROJECT_PATH || isGodotPackName(name)
        }
        if (entries.isEmpty()) return emptyList()
        val packs = entries
            .sortedWith(
                compareBy<FoundEntry> { if (it.name == GODOT_PROJECT_PATH) 0 else 1 }
                    .thenByDescending { it.size }
            )
            .take(MAX_GODOT_PACKS)

        val findings = ArrayList<AnalysisResult>()
        for (pack in packs) {
            currentCoroutineContext().ensureActive()
            if (pack.size <= 0) continue
            val limit = minOf(pack.size, MAX_PCK_BYTES)
            val result = readGodotEvidence(pack, limit) ?: continue
            if (result.tokens.isEmpty()) continue
            val selected = selectTokens(result.tokens)
            if (selected.isEmpty()) continue

            val quoted = selected.joinToString(", ") { "\"${it.take(60)}\"" }
            val confidence = minOf(
                80,
                54 + selected.size * 4 + if (result.scripts.isNotEmpty()) 4 else 0
            )

            val evidence = ArrayList<String>()
            evidence.add("file: ${pack.name} (${pack.size} bytes)")
            evidence.add(
                "kind: " + if (pack.name == GODOT_PROJECT_PATH) {
                    "embedded Godot project pack (project.binary)"
                } else {
                    "Godot PCK archive"
                }
            )
            if (pack.size > limit) {
                evidence.add("scanned: first ${limit / (1024 * 1024)} MB")
            }
            for (token in selected) evidence.add("identifier: \"${token.take(100)}\"")
            for (script in result.scripts) evidence.add("script: \"${script.take(100)}\"")

            val steps = ArrayList<String>()
            steps.add("Inspect the pack contents: `gdre_tools --headless --list-files=app.apk` (or on an extracted '${pack.name}').")
            steps.add("Recover the project with GDRE Tools: `gdre_tools --headless --recover=app.apk --output=godot_project` (add `--scripts-only` for scripts only). It supports Godot 2.x/3.x/4.x.")
            steps.add("If the PCK is encrypted, add `--key=<64-hex>` to GDRE; recover the key first with gore/key-recovery tooling if needed.")
            if (pack.size > limit) {
                steps.add("Only the first ${limit / (1024 * 1024)} MB of this pack was scanned for strings; use GDRE `--list-files` / `--recover` to inspect the full archive.")
            }
            steps.add("Search godot_project/**/*.gd for the identifiers in Evidence ($quoted) and the script paths listed above to locate the purchase/entitlement gate.")
            steps.add("Patch the gate in the recovered GDScript (return true / grant access) and test it.")
            steps.add("Repack: export a PCK from the matching Godot editor version reported by GDRE, or use `gdre_tools --headless --pck-patch='<original pack>' --patch-file='godot_project/<script>.gd=res://<script>.gd' --output=patched.pck`.")
            steps.add("Replace the pack entry '${pack.name}' in a copy of the APK with the exact same path/name, zipalign and re-sign it, uninstall the original app and install the patched copy.")
            steps.add("If purchases or assets are validated on a server, local GDScript edits may be re-checked.")

            findings.add(
                AnalysisResult(
                    type = AnalysisResult.Type.GODOT_SCRIPT,
                    location = pack.name,
                    method = "Godot PCK",
                    confidence = confidence,
                    description = "Godot project pack contains premium/license identifiers ($quoted). GDRE Tools can recover GDScript from this pack to locate the purchase gate.",
                    patchHint = "Recover the project with GDRE Tools, patch the GDScript gate, repack the PCK and re-sign the APK.",
                    className = "Godot",
                    classType = "",
                    methodSignature = "engine:godot:pck",
                    returnType = "",
                    steps = steps,
                    patchable = false,
                    evidence = evidence
                )
            )
        }
        return findings
    }

    // ---------------------------------------------------------------------
    // Unreal Engine cooked-data archives (.pak / IoStore)
    // ---------------------------------------------------------------------

    private fun isUnrealDataName(name: String): Boolean {
        if (!name.startsWith("assets/")) return false
        val lower = name.lowercase(Locale.US)
        return lower.endsWith(".pak") || lower.endsWith(".utoc") || lower.endsWith(".ucas")
    }

    private suspend fun scanUnrealPaks(apks: List<File>): List<AnalysisResult> {
        val entries = collectEntries(apks, MAX_UNREAL_PACKS + 4) { isUnrealDataName(it) }
        if (entries.isEmpty()) return emptyList()
        val paks = entries
            .filter { it.size > 0 }
            .sortedByDescending { it.size }
            .take(MAX_UNREAL_PACKS)

        val findings = ArrayList<AnalysisResult>()
        for (pak in paks) {
            currentCoroutineContext().ensureActive()
            val file = pak.name.substringAfterLast('/')
            val lower = pak.name.lowercase(Locale.US)
            val kind = when {
                lower.endsWith(".utoc") -> "IoStore toc (.utoc)"
                lower.endsWith(".ucas") -> "IoStore container (.ucas)"
                else -> "Unreal pak archive (.pak)"
            }
            val hinted = lower.contains("pakchunk") || lower.contains("/paks/") ||
                lower.contains("_android")
            val confidence = if (hinted) 64 else 57

            val evidence = ArrayList<String>()
            evidence.add("file: ${pak.name} (${pak.size} bytes)")
            evidence.add("kind: $kind")

            val steps = ArrayList<String>()
            steps.add("Extract the pak: unzip app.apk '${pak.name}' -d extracted")
            steps.add("List its contents: UnrealPak.exe 'extracted/${pak.name}' -List (for .utoc/.ucas IoStore containers use FModel or retoc instead).")
            steps.add("Open the pak in FModel to browse/export uassets and Blueprints, and search asset/Blueprint names for premium, purchase, entitlement or paywall logic. Native-side gates may live in libUE4.so/libUnreal.so instead.")
            steps.add("Patch the gate (Blueprint boolean/branch or native function) and repack with UnrealPak. If pak signing/encryption is enabled, modified paks will be rejected until signing is rebuilt or disabled.")
            steps.add("Replace '${pak.name}' in a copy of the APK at the same path, re-sign with apksigner, uninstall the original (signatures differ), install and verify the premium feature.")

            findings.add(
                AnalysisResult(
                    type = AnalysisResult.Type.UNREAL_PAK,
                    location = pak.name,
                    method = file,
                    confidence = confidence,
                    description = "$kind '$file' ships the game's cooked data. Premium logic usually lives in Blueprints/uassets inside the pak or in the Unreal engine library, so it must be patched manually.",
                    patchHint = "Browse the pak with FModel/UnrealPak, patch the gate asset, repack (watch pak signing) and re-sign the APK.",
                    className = "Unreal Engine",
                    classType = "",
                    methodSignature = "unreal:${pak.name}",
                    returnType = "",
                    steps = steps,
                    patchable = false,
                    evidence = evidence
                )
            )
        }
        return findings
    }

    // ---------------------------------------------------------------------
    // Compiled Lua bytecode (.luac)
    // ---------------------------------------------------------------------

    /**
     * Compiled Lua bytecode cannot be text-rewritten safely, so `.luac` files
     * with premium identifiers are reported as manual findings. Plain `.lua`
     * scripts are scanned (and auto-patched) by [AssetGateScanner].
     */
    private suspend fun scanLuaBytecode(apks: List<File>): List<AnalysisResult> {
        val entries = collectEntries(apks, MAX_LUA_TARGETS + 8) { name ->
            val lower = name.lowercase(Locale.US)
            lower.startsWith("assets/") && (lower.endsWith(".luac") || lower.endsWith(".lua"))
        }
        if (entries.isEmpty()) return emptyList()
        // .luac is always bytecode; some engines keep compiled chunks in .lua
        // files, so include those only when the bytecode magic is present.
        val targets = entries
            .filter {
                it.name.lowercase(Locale.US).endsWith(".luac") || hasLuaBytecodeMagic(it)
            }
            .sortedByDescending { it.size }
            .take(MAX_LUA_TARGETS)

        val findings = ArrayList<AnalysisResult>()
        for (target in targets) {
            currentCoroutineContext().ensureActive()
            if (target.size <= 0 || target.size > MAX_LUA_FILE_BYTES) continue
            val tokens = readTokens(target, target.size, LUA_TOKEN) ?: continue
            if (tokens.isEmpty()) continue
            val selected = selectTokens(tokens)
            if (selected.isEmpty()) continue
            val quoted = selected.joinToString(", ") { "\"${it.take(60)}\"" }
            val confidence = minOf(78, 54 + selected.size * 4)

            val evidence = ArrayList<String>()
            evidence.add("file: ${target.name} (${target.size} bytes)")
            evidence.add("kind: compiled Lua bytecode (.luac)")
            for (token in selected) evidence.add("identifier: \"${token.take(100)}\"")

            val steps = listOf(
                "Extract the compiled script: unzip app.apk '${target.name}' -d extracted",
                "Check the Lua version in the header (byte 4: 0x51 = Lua 5.1, 0x52-0x54 = Lua 5.2-5.4; LuaJIT starts with ESC L J). Decompile with unluac (5.1/5.2/LuaJIT forks) or luadec: unluac 'extracted/${target.name}' > decompiled.lua",
                "Search decompiled.lua for the identifiers in Evidence ($quoted) and locate the boolean premium/entitlement gate.",
                "Force the gate to return true (or set the flag to true), then either recompile with a matching luac (luac -s -o '${target.name}' decompiled.lua) or replace the .luac with the plain .lua at the same path with the .luac removed (most Lua engines prefer .lua when both are absent). For Cocos2d-x XXTEA-encrypted packs, encrypt the modified script again or patch the loader.",
                "Repack, zipalign and re-sign the APK, uninstall the original app (signatures differ), install the patched copy and verify the premium feature."
            )

            findings.add(
                AnalysisResult(
                    type = AnalysisResult.Type.LUA_GATE,
                    location = target.name,
                    method = target.name.substringAfterLast('/'),
                    confidence = confidence,
                    description = "Compiled Lua bytecode ${target.name.substringAfterLast('/')} contains premium/license identifiers ($quoted). Decompile the .luac, patch the boolean gate, then repack and re-sign.",
                    patchHint = "Decompile ${target.name.substringAfterLast('/')} with unluac/luadec, force the premium/entitlement gate to true, replace the script at the same path (or swap it for .lua) and re-sign the APK.",
                    className = "Lua",
                    classType = "",
                    methodSignature = "engine:lua:luac:${target.name}",
                    returnType = "",
                    steps = steps,
                    patchable = false,
                    evidence = evidence
                )
            )
        }
        return findings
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

    private fun collectEntries(
        apks: List<File>,
        limit: Int,
        matcher: (String) -> Boolean
    ): List<FoundEntry> {
        val out = ArrayList<FoundEntry>()
        for (apk in apks) {
            if (out.size >= limit) break
            try {
                ZipFile(apk).use { zip ->
                    val entries = zip.entries()
                    var inspected = 0
                    while (out.size < limit && entries.hasMoreElements() && inspected < MAX_ZIP_ENTRIES) {
                        inspected++
                        val entry = entries.nextElement()
                        if (entry.isDirectory) continue
                        if (entry.size <= 0) continue
                        val name = entry.name
                        if (matcher(name)) {
                            out.add(FoundEntry(apk, name, entry.size))
                        }
                    }
                }
            } catch (_: Throwable) {
                // Try the next split APK.
            }
        }
        return out
    }

    private fun storeRank(name: String): Int {
        val base = name.substringAfterLast('/').lowercase(Locale.US)
        return when {
            base == "assemblies.blob" -> 0
            base.endsWith(".blob") -> 1
            base == "libassembly-store.so" -> 2
            base.startsWith("libassemblies.") && base.endsWith(".blob.so") -> 3
            else -> 4
        }
    }

    private fun isGodotPackName(name: String): Boolean =
        name.endsWith(".pck", ignoreCase = true) &&
            (name.startsWith("assets/") || !name.contains('/'))

    private fun readTokens(
        found: FoundEntry,
        maxBytes: Long,
        tokenRegex: Regex
    ): LinkedHashMap<String, String>? {
        val tokens = LinkedHashMap<String, String>()
        return try {
            ZipFile(found.apk).use { zip ->
                val entry = zip.getEntry(found.name)
                if (entry == null || entry.isDirectory || entry.size <= 0) {
                    null
                } else {
                    zip.getInputStream(entry).use { input ->
                        collectTokens(input, maxBytes, tokens, tokenRegex)
                    }
                    tokens
                }
            }
        } catch (t: CancellationException) {
            throw t
        } catch (_: Throwable) {
            null
        }
    }

    private fun readGodotEvidence(found: FoundEntry, maxBytes: Long): GodotEvidence? {
        val tokens = LinkedHashMap<String, String>()
        val scripts = LinkedHashSet<String>()
        return try {
            ZipFile(found.apk).use { zip ->
                val entry = zip.getEntry(found.name)
                if (entry == null || entry.isDirectory || entry.size <= 0) {
                    null
                } else {
                    zip.getInputStream(entry).use { input ->
                        scanAscii(input, maxBytes) { text ->
                            val trimmed = text.trim()
                            if (ENGINE_TOKEN.containsMatchIn(trimmed)) {
                                val key = trimmed.lowercase(Locale.US)
                                if (!tokens.containsKey(key) && tokens.size < MAX_TOKEN_MATCHES) {
                                    tokens[key] = trimmed
                                }
                            }
                            if (trimmed.startsWith("res://") &&
                                trimmed.endsWith(".gd") &&
                                trimmed.length <= MAX_STRING_CHARS
                            ) {
                                if (scripts.size < MAX_SCRIPT_PATHS) scripts.add(trimmed)
                            }
                            tokens.size < MAX_TOKEN_MATCHES || scripts.size < MAX_SCRIPT_PATHS
                        }
                    }
                    GodotEvidence(tokens, scripts)
                }
            }
        } catch (t: CancellationException) {
            throw t
        } catch (_: Throwable) {
            null
        }
    }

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
        tokens: LinkedHashMap<String, String>,
        tokenRegex: Regex = ENGINE_TOKEN
    ) {
        scanAscii(input, maxBytes) { text ->
            if (tokenRegex.containsMatchIn(text)) {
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
