package com.apkpatcher.analyzer

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.Locale
import java.util.zip.ZipFile

@kotlinx.serialization.Serializable
data class EngineWorkflow(
    val files: List<EngineFile> = emptyList(),
    val commands: List<String> = emptyList(),
    val steps: List<String> = emptyList()
) {
    @kotlinx.serialization.Serializable
    data class EngineFile(
        val role: String = "",
        val path: String = "",
        val sizeBytes: Long = 0L,
        val detail: String = ""
    )
}

@kotlinx.serialization.Serializable
data class AppProfile(
    val engine: Engine,
    val label: String,
    val summary: String,
    val notes: List<String>,
    val dexPatchable: Boolean,
    /** Nullable so history JSON saved before workflows were added still loads. */
    val workflow: EngineWorkflow? = null
) {
    enum class Engine {
        ANDROID, UNITY_IL2CPP, UNITY_MONO, FLUTTER, REACT_NATIVE, CORDOVA, XAMARIN, GODOT, UNREAL, LUA
    }
}

/**
 * Fingerprints the app engine from the APK's native libraries and asset layout.
 * Dex scanning is only meaningful for native Android (and partially RN/Cordova);
 * for Unity / Flutter / Xamarin / Godot the gate lives outside the dex files.
 */
object AppProfiler {
    private const val MAX_ZIP_ENTRIES = 40000
    private const val UNITY_METADATA_PATH = "assets/bin/Data/Managed/Metadata/global-metadata.dat"
    private const val FLUTTER_KERNEL_PATH = "assets/flutter_assets/kernel_blob.bin"

    private data class EntryInfo(
        val apk: File,
        val name: String,
        val size: Long
    )

    private data class HermesProbe(
        val isHermes: Boolean,
        val header: HermesBytecode.Header?
    )

    suspend fun profile(apk: File): AppProfile = profile(listOf(apk))

    suspend fun profile(apks: List<File>): AppProfile = withContext(Dispatchers.IO) { detect(apks) }

    private fun collectEntries(apks: List<File>): List<EntryInfo> {
        val out = ArrayList<EntryInfo>()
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
                        if (!isRelevantEntry(name)) continue
                        out.add(EntryInfo(apk, name, entry.size))
                    }
                }
            } catch (_: Throwable) {
                // A broken split APK must not stop profiling the rest.
            }
        }
        return out
    }

    private fun isRelevantEntry(name: String): Boolean =
        name.startsWith("lib/") ||
            name.startsWith("assemblies/") ||
            name.startsWith("assets/assemblies/") ||
            name.startsWith("assets/bin/Data/Managed/") ||
            name.startsWith("assets/flutter_assets/") ||
            name.startsWith("assets/www/") ||
            name == "assets/index.android.bundle" ||
            (name.startsWith("assets/") &&
                (name.endsWith(".bundle") || name.endsWith(".jsbundle") || name.endsWith(".hbc"))) ||
            name == "assets/project.binary" ||
            isGodotPackName(name) ||
            isUnrealDataName(name) ||
            isLuaScriptName(name)

    private fun isGodotPackName(name: String): Boolean =
        name.endsWith(".pck", ignoreCase = true) &&
            (name.startsWith("assets/") || !name.contains('/'))

    /** Plain or compiled Lua scripts shipped under assets/ (LÖVE, Cocos2d-x, Solar2D). */
    private fun isLuaScriptName(name: String): Boolean {
        if (!name.startsWith("assets/")) return false
        val lower = name.lowercase(Locale.US)
        return lower.endsWith(".lua") || lower.endsWith(".luac")
    }

    /**
     * Stock VLC playlist/meta helper scripts (assets/lua/playlist, meta, modules,
     * intf, extensions). Many Android apps bundle libvlc with these Lua helpers;
     * they are not app logic, so they must not mark the app as a Lua game engine.
     */
    internal fun isVlcLuaHelper(name: String): Boolean {
        val lower = name.lowercase(Locale.US)
        return VLC_LUA_DIRS.any { lower.startsWith(it) }
    }

    private val VLC_LUA_DIRS = listOf(
        "assets/lua/playlist/",
        "assets/lua/meta/",
        "assets/lua/modules/",
        "assets/lua/intf/",
        "assets/lua/extensions/"
    )

    private fun isUnrealDataName(name: String): Boolean {
        if (!name.startsWith("assets/")) return false
        val lower = name.lowercase(Locale.US)
        return lower.endsWith(".pak") || lower.endsWith(".utoc") || lower.endsWith(".ucas")
    }

    private fun detect(apks: List<File>): AppProfile {
        val entries = collectEntries(apks)
        if (entries.isEmpty()) return android()

        fun hasPrefix(prefix: String) = entries.any { it.name.startsWith(prefix) }
        fun hasExact(name: String) = entries.any { it.name == name }
        fun hasLib(fragment: String) =
            entries.any { it.name.startsWith("lib/") && it.name.endsWith(fragment) }

        return when {
            hasLib("/libil2cpp.so") ||
                hasExact(UNITY_METADATA_PATH) ||
                hasPrefix("assets/bin/Data/Managed/Metadata/") ->
                AppProfile(
                    AppProfile.Engine.UNITY_IL2CPP,
                    "Unity · IL2CPP",
                    "Game logic is compiled to native code, not dex. Dex findings will not unlock this app.",
                    listOf(
                        "Targets: lib/<abi>/libil2cpp.so + assets/bin/Data/Managed/Metadata/global-metadata.dat.",
                        "Use Il2CppDumper on the metadata to find the premium method, then patch the native library on a copy you own.",
                        "Nothing in the auto-patcher can modify IL2CPP methods."
                    ),
                    dexPatchable = false,
                    workflow = unityIl2cppWorkflow(entries)
                )
            hasLib("/libunity.so") || hasLib("/libmono.so") ||
                hasPrefix("assets/bin/Data/Managed/") ->
                AppProfile(
                    AppProfile.Engine.UNITY_MONO,
                    "Unity · Mono",
                    "C# assemblies ship as DLLs in assets/bin/Data/Managed/.",
                    listOf(
                        "The gate lives in Assembly-CSharp.dll — dex matches are usually the UnityPlayer wrapper.",
                        "Plain managed DLLs can be auto-patched when the engine scanner finds boolean premium gate methods; other cases still need a .NET editor on a copy you own."
                    ),
                    dexPatchable = false,
                    workflow = unityMonoWorkflow(entries)
                )
            hasLib("/libflutter.so") || hasPrefix("assets/flutter_assets/") ->
                AppProfile(
                    AppProfile.Engine.FLUTTER,
                    "Flutter",
                    "UI and logic are AOT-compiled into Dart (libapp.so).",
                    listOf(
                        "Dex matches are only the Flutter embedding; the gate is inside lib/<abi>/libapp.so.",
                        "Unlocking requires Dart snapshot patching (e.g. blutter + libapp.so edits) — dex auto-patch will not work."
                    ),
                    dexPatchable = false,
                    workflow = flutterWorkflow(entries)
                )
            hasLib("/libUE4.so") || hasLib("/libUnreal.so") ||
                entries.any { isUnrealDataName(it.name) } ->
                AppProfile(
                    AppProfile.Engine.UNREAL,
                    "Unreal Engine",
                    "Game logic ships as cooked Blueprints/C++ data in .pak archives (or IoStore .utoc/.ucas), not in dex.",
                    listOf(
                        "The gate usually lives in a Blueprint/uasset inside the pak or in libUE4.so/libUnreal.so — dex matches are only the engine bootstrap.",
                        "Browse the pak with FModel/UnrealPak, patch the gate asset on a copy you own, repack and re-sign."
                    ),
                    dexPatchable = false,
                    workflow = unrealWorkflow(entries)
                )
            hasLib("/libhermes.so") || hasLib("/libreactnativejni.so") ||
                entries.any {
                    it.name == "assets/index.android.bundle" ||
                        (it.name.startsWith("assets/") &&
                            (it.name.endsWith(".bundle") || it.name.endsWith(".jsbundle") || it.name.endsWith(".hbc")))
                } ->
                AppProfile(
                    AppProfile.Engine.REACT_NATIVE,
                    "React Native",
                    "App logic ships in assets/index.android.bundle (Hermes bytecode or plain JS).",
                    listOf(
                        "The gate is usually in the JS bundle, not in dex.",
                        "Plain JS bundles can be auto-patched; Hermes bytecode findings include the extracted string id and version-specific HASM patch steps."
                    ),
                    dexPatchable = true,
                    workflow = reactNativeWorkflow(entries)
                )
            hasPrefix("assets/www/") &&
                (hasExact("assets/www/index.html") || hasExact("assets/www/cordova.js") ||
                    hasExact("assets/www/cordova_plugins.js")) ->
                AppProfile(
                    AppProfile.Engine.CORDOVA,
                    "Cordova / Ionic",
                    "Logic ships as web assets under assets/www/.",
                    listOf(
                        "Check assets/www/*.js for the gate first; dex gates usually belong to plugins.",
                        "Both JavaScript edits and dex patches can apply."
                    ),
                    dexPatchable = true
                )
            hasLib("/libgodot_android.so") || hasExact("assets/project.binary") ||
                entries.any { isGodotPackName(it.name) } ->
                AppProfile(
                    AppProfile.Engine.GODOT,
                    "Godot",
                    "Scripts and scenes ship in the PCK data archive (assets/project.binary or *.pck), not in dex.",
                    listOf(
                        "Patch the PCK archive on a copy you own, then re-sign the APK.",
                        "GDRE Tools recovers GDScript and scenes from Godot 2.x/3.x/4.x packs."
                    ),
                    dexPatchable = false,
                    workflow = godotWorkflow(entries)
                )
            hasLib("/liblove.so") || hasLib("/libcocos2dlua.so") ||
                hasLib("/libsolar2d.so") || hasLib("/libcorona.so") ||
                (entries.any { isLuaScriptName(it.name) && !isVlcLuaHelper(it.name) } &&
                    !hasLib("/libreactnativejni.so") &&
                    !hasLib("/libflutter.so") &&
                    !hasLib("/libil2cpp.so") &&
                    !hasLib("/libmonodroid.so")) ->
                AppProfile(
                    AppProfile.Engine.LUA,
                    "Lua engine (LÖVE / Cocos2d-x / Solar2D)",
                    "Game logic and premium checks ship as Lua scripts under assets/ (plain .lua or compiled .luac).",
                    listOf(
                        "Plain .lua scripts are scanned like JS assets: local boolean premium gates are auto-rewritten.",
                        "Compiled .luac bytecode and encrypted/XXTEA packs (Cocos2d-x) must be decompiled or patched manually.",
                        "Dex findings can still be auto-patched."
                    ),
                    dexPatchable = true,
                    workflow = luaWorkflow(entries)
                )
            hasLib("/libmonodroid.so") || hasLib("/libmonosgen-2.0.so") ||
                hasLib("/libmono-android.debug.so") || hasLib("/libmono-android.release.so") ||
                hasLib("/libassembly-store.so") || hasLib(".blob.so") ||
                hasPrefix("assemblies/") || hasPrefix("assets/assemblies/") ->
                AppProfile(
                    AppProfile.Engine.XAMARIN,
                    "Xamarin / .NET",
                    "Managed code ships as .NET assemblies (DLLs or an assembly store).",
                    listOf(
                        "Dex findings are only the Mono runtime bootstrap.",
                        "Plain app DLLs with simple boolean gate methods can be auto-patched; assembly stores and complex gates still need dnSpy/ILSpy or pyxamstore."
                    ),
                    dexPatchable = false,
                    workflow = xamarinWorkflow(entries)
                )
            else -> android()
        }
    }

    private fun reactNativeWorkflow(entries: List<EntryInfo>): EngineWorkflow {
        val bundle = entries
            .filter {
                it.name == "assets/index.android.bundle" ||
                    (it.name.startsWith("assets/") &&
                        (it.name.endsWith(".bundle") || it.name.endsWith(".jsbundle") || it.name.endsWith(".hbc")))
            }
            .sortedWith(
                compareBy<EntryInfo> { if (it.name == "assets/index.android.bundle") 0 else 1 }
                    .thenByDescending { it.size }
            )
            .firstOrNull()
        val runtime = entries
            .filter {
                it.name.startsWith("lib/") &&
                    (it.name.endsWith("/libhermes.so") || it.name.endsWith("/libreactnativejni.so"))
            }
            .sortedWith(compareBy<EntryInfo> { abiPriority(it.name) }.thenByDescending { it.size })

        val bundlePath = bundle?.name ?: "assets/index.android.bundle"
        val probe = bundle?.let { readHermesProbe(it) }
        val header = probe?.header
        val hermesBytes = probe?.isHermes == true

        val files = ArrayList<EngineWorkflow.EngineFile>()
        if (bundle != null) {
            val detail = when {
                header != null -> {
                    val parts = ArrayList<String>()
                    parts.add("Hermes v${header.version} (layout ${header.layoutClass})")
                    parts.add("${header.stringCount} strings")
                    parts.add("${header.functionCount} functions")
                    if (header.hasDebugInfo) parts.add("debug info")
                    if (header.delta) parts.add("delta form")
                    parts.joinToString(" · ")
                }
                hermesBytes -> "Hermes bytecode · header unreadable · inspect manually"
                else -> "plain JavaScript · auto-patchable boolean gates"
            }
            files.add(
                EngineWorkflow.EngineFile(
                    role = "React Native bundle",
                    path = bundle.name,
                    sizeBytes = bundle.size,
                    detail = detail
                )
            )
        }
        for (lib in runtime.take(2)) {
            files.add(
                EngineWorkflow.EngineFile(
                    role = if (lib.name.endsWith("/libhermes.so")) "Hermes runtime" else "React Native JNI",
                    path = lib.name,
                    sizeBytes = lib.size,
                    detail = abiName(lib.name)
                )
            )
        }

        val commands = ArrayList<String>()
        commands.add("unzip app.apk '$bundlePath' -d rn_extracted")
        when {
            header != null && !header.delta -> {
                commands.add("hermes-decomp info 'rn_extracted/$bundlePath'")
                if (header.version <= 96) {
                    commands.add("hbc-disassembler 'rn_extracted/$bundlePath' rn_bundle.hasm")
                    commands.add("hbctool disasm 'rn_extracted/$bundlePath' rn_hasm")
                    commands.add("hbctool asm rn_hasm 'rn_extracted/$bundlePath.patched'")
                } else {
                    commands.add("hermes-decomp disasm 'rn_extracted/$bundlePath' --output rn_bundle.hasm")
                    commands.add("hermes-decomp emit-hasm 'rn_extracted/$bundlePath' --function 0 -o func.hasm")
                    commands.add("hermes-decomp asm 'rn_extracted/$bundlePath' func.hasm --function 0 -o 'rn_extracted/$bundlePath.patched'")
                }
            }
            header != null -> {
                commands.add("hermes-decomp info 'rn_extracted/$bundlePath'")
            }
            hermesBytes -> {
                commands.add("hermes-decomp info 'rn_extracted/$bundlePath'")
                commands.add("hermes-decomp disasm 'rn_extracted/$bundlePath' --output rn_bundle.hasm")
            }
            else -> commands.add("apktool d app.apk -o decoded")
        }

        val steps = ArrayList<String>()
        when {
            header != null && !header.delta -> {
                steps.add(
                    "This bundle is Hermes v${header.version} bytecode (layout ${header.layoutClass}). " +
                        "Use the HBC string id shown in each Hermes finding; plain JS auto-patching does not apply."
                )
                steps.add("Inspect with hermes-decomp info (or hbc-file-parser), then disassemble to HASM using a tool that supports HBC ${header.version}.")
                if (header.version <= 98) {
                    steps.add("For editable HASM use an hbctool build that supports HBC ${header.version} (newer hbctool-cli covers newer versions; classic hbctool stops at 76), or hermes-decomp disasm/emit-hasm.")
                    steps.add("Edit instruction.hasm (or the hermes-decomp HASM file): replace the gate's conditional branch with an unconditional jump, or make the gate function return true (LoadConstTrue; Ret).")
                    steps.add("Reassemble with hbctool asm (or hermes-decomp asm/patch-function for HBC 97/98), replace $bundlePath in the APK, re-sign with apksigner, uninstall the original and install the patched APK.")
                } else {
                    steps.add("Use hermes-decomp to emit HASM for the function, patch the gate branch/return to true, reassemble with hermes-decomp asm and verify the output (for example hermes-decomp asm-check).")
                    steps.add("Replace $bundlePath in the APK, re-sign with apksigner, uninstall the original and install the patched APK.")
                }
                if (header.hasDebugInfo) {
                    steps.add("Debug info is present, which helps locate function names/lines; do not rely on source maps if the bundle was rebuilt.")
                }
                if (header.segmentId > 0) {
                    steps.add("The bundle is segmented (segmentID ${header.segmentId}); keep segment IDs consistent when rebuilding.")
                }
            }
            header != null -> {
                steps.add(
                    "This bundle uses Hermes delta-prepped form (inverted magic, HBC v${header.version}, layout ${header.layoutClass}). " +
                        "Findings from the string table are manual-only like normal Hermes bytecode."
                )
                steps.add("Delta bundles are not normal HBC files and standard disassemblers may reject the inverted magic. Normalize the bundle with a delta-aware Hermes workflow or extract the full bundle from an app build you own.")
                steps.add("Once you have normal HBC v${header.version}, disassemble to HASM, force the gate branch or return true, reassemble, replace $bundlePath, re-sign with apksigner, uninstall the original and install the patched APK.")
            }
            hermesBytes -> {
                steps.add("This bundle starts with the Hermes magic bytes, but its header or string table could not be parsed (delta form, truncated file or an unsupported layout).")
                steps.add("Confirm the version on desktop with hermes-decomp info (or hbc-file-parser), then disassemble with a tool that supports that HBC version (hbc-disassembler, hbctool or hermes-decomp disasm/emit-hasm).")
                steps.add("Use the string id or raw byte offset from the Hermes finding, force the gate branch or return true in HASM, reassemble, replace $bundlePath in the APK, re-sign, uninstall the original and install the patched APK.")
            }
            else -> {
                steps.add("This bundle looks like plain JavaScript. The asset scanner finds gate variables and marks locally patchable ones for AUTO-PATCH.")
                steps.add("For manual edits use apktool/jadx, change the premium boolean guard in the JS asset, rebuild, re-sign, uninstall the original and install the patched APK.")
                steps.add("If the bundle later switches to Hermes bytecode, use hermes-decomp/hbctool on the extracted bundle and re-check the Hermes findings.")
            }
        }
        steps.add("Only patch apps you own or are authorized to test; dex findings remain auto-patchable alongside manual bundle edits.")
        return EngineWorkflow(files = files, commands = commands, steps = steps)
    }

    private fun unrealWorkflow(entries: List<EntryInfo>): EngineWorkflow {
        val libs = entries
            .filter {
                it.name.startsWith("lib/") &&
                    (it.name.substringAfterLast('/') == "libUE4.so" ||
                        it.name.substringAfterLast('/') == "libUnreal.so")
            }
            .sortedWith(compareBy<EntryInfo> { abiPriority(it.name) }.thenByDescending { it.size })
        val paks = entries
            .filter { isUnrealDataName(it.name) }
            .sortedByDescending { it.size }
        val libPath = libs.firstOrNull()?.name
        val pakPath = paks.firstOrNull()?.name

        val files = ArrayList<EngineWorkflow.EngineFile>()
        for (lib in libs.take(2)) {
            files.add(
                EngineWorkflow.EngineFile(
                    role = "Unreal engine library",
                    path = lib.name,
                    sizeBytes = lib.size,
                    detail = abiName(lib.name)
                )
            )
        }
        for (pak in paks.take(4)) {
            val ext = pak.name.substringAfterLast('.', "").lowercase(Locale.US)
            files.add(
                EngineWorkflow.EngineFile(
                    role = if (ext == "pak") "Unreal pak archive" else "Unreal IoStore container",
                    path = pak.name,
                    sizeBytes = pak.size,
                    detail = ext.uppercase(Locale.US)
                )
            )
        }

        val commands = ArrayList<String>()
        if (libPath != null) {
            commands.add("unzip app.apk '$libPath' -d extracted")
        }
        if (pakPath != null) {
            commands.add("unzip app.apk '$pakPath' -d extracted")
            commands.add("UnrealPak.exe 'extracted/$pakPath' -List")
            commands.add("UnrealPak.exe 'extracted/$pakPath' -Extract 'extracted_pak'")
        }

        val steps = ArrayList<String>()
        steps.add("Extract the Unreal engine library and pak archives listed above from a copy of the APK you own.")
        steps.add("List and browse the cooked assets: run UnrealPak -List on the pak, or open it in FModel to browse/export uassets and Blueprints.")
        steps.add("Search Blueprint/asset names and exported scripts for premium, purchase, entitlement or paywall logic; native-side gates may instead live in libUE4.so/libUnreal.so (search its strings/symbols and inspect in Ghidra/IDA).")
        steps.add("Patch the gate (Blueprint boolean/branch or native function return), then repack the pak with UnrealPak. If pak signing/encryption is enabled, the game will reject modified paks until signing is rebuilt or disabled.")
        if (paks.any { it.name.lowercase(Locale.US).endsWith(".utoc") }) {
            steps.add("IoStore containers (.utoc/.ucas) are handled by FModel and IoStore utilities (e.g. retoc) rather than classic UnrealPak; keep the .utoc/.ucas pair together when repacking.")
        }
        steps.add("Replace the pak/library entry in the APK at the exact same path, re-sign with apksigner, uninstall the original (signatures differ), install and verify the premium feature.")
        steps.add("Only patch apps you own or are authorized to test; dex findings for Unreal apps are usually just the engine bootstrap.")
        return EngineWorkflow(files = files, commands = commands, steps = steps)
    }

    private fun readHermesProbe(entry: EntryInfo): HermesProbe {
        return try {
            ZipFile(entry.apk).use { zip ->
                val ze = zip.getEntry(entry.name) ?: return HermesProbe(false, null)
                if (ze.isDirectory || ze.size <= 0) return HermesProbe(false, null)
                zip.getInputStream(ze).use { input ->
                    val head = ByteArray(HermesBytecode.HEADER_SIZE)
                    var total = 0
                    while (total < head.size) {
                        val n = input.read(head, total, head.size - total)
                        if (n < 0) break
                        total += n
                    }
                    if (!HermesBytecode.looksLike(head, minOf(total, 8))) {
                        HermesProbe(false, null)
                    } else {
                        val header = if (total >= HermesBytecode.HEADER_SIZE) {
                            HermesBytecode.parseHeader(head)
                        } else {
                            null
                        }
                        HermesProbe(true, header)
                    }
                }
            }
        } catch (_: Throwable) {
            HermesProbe(false, null)
        }
    }

    private fun unityIl2cppWorkflow(entries: List<EntryInfo>): EngineWorkflow {
        val libs = entries
            .filter { it.name.startsWith("lib/") && it.name.substringAfterLast('/') == "libil2cpp.so" }
            .sortedWith(compareBy<EntryInfo> { abiPriority(it.name) }.thenByDescending { it.size })
        val metadata = entries.firstOrNull { it.name == UNITY_METADATA_PATH }
            ?: entries.firstOrNull {
                it.name.startsWith("assets/bin/Data/Managed/Metadata/") &&
                    it.name.endsWith("global-metadata.dat")
            }

        val libPath = libs.firstOrNull()?.name ?: "lib/arm64-v8a/libil2cpp.so"
        val metaPath = metadata?.name ?: UNITY_METADATA_PATH
        val metaDetail = metadata?.let { inspectMetadataHeader(it.apk, it.name) } ?: "not found"

        val files = ArrayList<EngineWorkflow.EngineFile>()
        for (lib in libs.take(4)) {
            files.add(
                EngineWorkflow.EngineFile(
                    role = "IL2CPP library",
                    path = lib.name,
                    sizeBytes = lib.size,
                    detail = abiName(lib.name)
                )
            )
        }
        if (metadata != null) {
            files.add(
                EngineWorkflow.EngineFile(
                    role = "IL2CPP metadata",
                    path = metadata.name,
                    sizeBytes = metadata.size,
                    detail = metaDetail
                )
            )
        }

        val commands = listOf(
            "unzip app.apk '$libPath' '$metaPath' -d extracted",
            "Il2CppDumper.exe 'extracted/$libPath' 'extracted/$metaPath' dump_out"
        )

        val steps = ArrayList<String>()
        steps.add("Extract the selected ${abiName(libPath)} libil2cpp.so and global-metadata.dat (files listed below).")
        steps.add("Run Il2CppDumper to generate dump.cs, DummyDll and Ghidra/IDA scripts (ghidra.py, ida.py).")
        steps.add("Search dump_out/dump.cs for premium/license method names from the findings; open libil2cpp.so in Ghidra/IDA and run dump_out/ghidra.py or ida.py.")
        steps.add("Patch the method or branch that returns the gate (ARM64 true: `mov w0, #1; ret`), keep 4 KB .so alignment, repack and re-sign.")
        if (!metaDetail.startsWith("header OK")) {
            steps.add("Metadata detail: $metaDetail. If Il2CppDumper rejects it, try Zygisk-Il2CppDumper on a rooted test device or use a runtime dump.")
        }
        return EngineWorkflow(files = files, commands = commands, steps = steps)
    }

    private fun unityMonoWorkflow(entries: List<EntryInfo>): EngineWorkflow {
        val managed = entries
            .filter {
                (it.name.startsWith("assets/bin/Data/Managed/") && it.name.endsWith(".dll")) ||
                    (it.name.startsWith("assemblies/") && it.name.endsWith(".dll"))
            }
            .sortedWith(
                compareByDescending<EntryInfo> {
                    val base = it.name.substringAfterLast('/')
                    base == "Assembly-CSharp.dll" || base.startsWith("Assembly-CSharp")
                }.thenByDescending { it.size }
            )

        val files = ArrayList<EngineWorkflow.EngineFile>()
        for (dll in managed.take(4)) {
            files.add(
                EngineWorkflow.EngineFile(
                    role = "Managed assembly",
                    path = dll.name,
                    sizeBytes = dll.size,
                    detail = if (dll.name.endsWith("Assembly-CSharp.dll")) "game logic" else "dependency"
                )
            )
        }

        val commands = listOf(
            "unzip app.apk 'assets/bin/Data/Managed/*' -d extracted",
            "ilspycmd 'extracted/assets/bin/Data/Managed/Assembly-CSharp.dll' -o decompiled"
        )

        val steps = ArrayList<String>()
        steps.add("Extract the managed DLLs (files listed below); game logic is usually in Assembly-CSharp.dll.")
        steps.add("Open the DLL in dnSpy or ILSpy (or run ilspycmd) and search for premium/VIP/license methods and the flags that gate features.")
        steps.add("Simple boolean premium gate methods in plain DLLs (for example Assembly-CSharp.dll) are auto-patched by the engine scanner to return true; review the candidate methods in dnSpy first and leave the finding unselected if they are not the right gates.")
        steps.add("For complex gates (non-boolean, property getters with side effects, obfuscated state machines) patch the method manually in dnSpy, save the module, replace the DLL inside the APK, re-sign, uninstall the original app and install the patched copy.")
        steps.add("Plain managed DLL edits are only for copies you own; engine findings marked manual need an external .NET editor.")
        if (!managed.any { it.name.endsWith("Assembly-CSharp.dll") }) {
            steps.add("Assembly-CSharp.dll was not found by exact name; check other assembly names for the game logic (for example an obfuscated or renamed assembly).")
        }
        return EngineWorkflow(files = files, commands = commands, steps = steps)
    }

    private fun flutterWorkflow(entries: List<EntryInfo>): EngineWorkflow {
        val appLibs = entries
            .filter { it.name.startsWith("lib/") && it.name.substringAfterLast('/') == "libapp.so" }
            .sortedWith(compareBy<EntryInfo> { abiPriority(it.name) }.thenByDescending { it.size })
        val kernel = entries.firstOrNull { it.name == FLUTTER_KERNEL_PATH }
            ?: entries.firstOrNull {
                it.name.startsWith("assets/flutter_assets/") && it.name.endsWith("kernel_blob.bin")
            }

        val files = ArrayList<EngineWorkflow.EngineFile>()
        for (lib in appLibs.take(4)) {
            files.add(
                EngineWorkflow.EngineFile(
                    role = "Dart AOT snapshot",
                    path = lib.name,
                    sizeBytes = lib.size,
                    detail = abiName(lib.name)
                )
            )
        }
        if (kernel != null) {
            files.add(
                EngineWorkflow.EngineFile(
                    role = "Dart kernel bundle",
                    path = kernel.name,
                    sizeBytes = kernel.size,
                    detail = "debug/profile build"
                )
            )
        }

        val arm64 = appLibs.firstOrNull { it.name.contains("/arm64-v8a/") } ?: appLibs.firstOrNull()
        val libDir = arm64?.name?.substringBeforeLast('/') ?: "lib/arm64-v8a"
        val commands = listOf(
            "unzip app.apk '$libDir/*' -d extracted",
            "git clone https://github.com/worawit/blutter",
            "cd blutter && python3 blutter.py '../extracted/$libDir' ../blutter_out"
        )

        val steps = ArrayList<String>()
        steps.add("Extract the Flutter ${abiName(libDir)} libapp.so (blutter currently supports arm64 and recent Dart versions).")
        steps.add("Run blutter to recover Dart symbols and assembly: blutter_out/asm/*, objs.txt and blutter_frida.js.")
        steps.add("Search blutter_out/asm and objs.txt for the premium/license strings from the findings, then locate the Dart getter/branch returning the gate.")
        steps.add("Patch the ARM64 instructions in libapp.so (or use blutter_frida.js as a runtime hook), keep 4 KB .so alignment, repack and re-sign.")
        if (arm64 == null && appLibs.isNotEmpty()) {
            steps.add("No arm64-v8a libapp.so was found; blutter may not support this ABI, so use a 64-bit split or a Flutter-aware disassembler.")
        }
        if (kernel != null) {
            steps.add("A debug kernel_blob.bin is present; the engine scanner checks it for gate names. Release builds use libapp.so.")
        }
        return EngineWorkflow(files = files, commands = commands, steps = steps)
    }

    private fun xamarinWorkflow(entries: List<EntryInfo>): EngineWorkflow {
        val managed = entries.filter {
            it.name.startsWith("assemblies/") || it.name.startsWith("assets/assemblies/")
        }
        val dlls = managed
            .filter { it.name.lowercase(Locale.US).endsWith(".dll") }
            .sortedWith(
                compareBy<EntryInfo> { if (isFrameworkManagedAssembly(it.name)) 1 else 0 }
                    .thenByDescending { it.size }
            )
        val blobs = managed
            .filter { it.name.lowercase(Locale.US).endsWith(".blob") }
            .sortedWith(
                compareBy<EntryInfo> { if (it.name.substringAfterLast('/').lowercase(Locale.US) == "assemblies.blob") 0 else 1 }
                    .thenByDescending { it.size }
            )
        val manifests = managed.filter { it.name.lowercase(Locale.US).endsWith(".manifest") }
        val libStores = entries
            .filter {
                if (!it.name.startsWith("lib/")) return@filter false
                val base = it.name.substringAfterLast('/').lowercase(Locale.US)
                base == "libassembly-store.so" ||
                    (base.startsWith("libassemblies.") && base.endsWith(".blob.so"))
            }
            .sortedWith(compareBy<EntryInfo> { abiPriority(it.name) }.thenByDescending { it.size })

        val files = ArrayList<EngineWorkflow.EngineFile>()
        for (dll in dlls.take(4)) {
            files.add(
                EngineWorkflow.EngineFile(
                    role = "Managed assembly",
                    path = dll.name,
                    sizeBytes = dll.size,
                    detail = if (isFrameworkManagedAssembly(dll.name)) "dependency" else "app logic"
                )
            )
        }
        blobs.firstOrNull()?.let { blob ->
            files.add(
                EngineWorkflow.EngineFile(
                    role = "Assembly store",
                    path = blob.name,
                    sizeBytes = blob.size,
                    detail = "packed DLLs (pyxamstore)"
                )
            )
        }
        manifests.firstOrNull()?.let { manifest ->
            files.add(
                EngineWorkflow.EngineFile(
                    role = "Assembly manifest",
                    path = manifest.name,
                    sizeBytes = manifest.size,
                    detail = "store index"
                )
            )
        }
        libStores.firstOrNull()?.let { store ->
            files.add(
                EngineWorkflow.EngineFile(
                    role = "Assembly store (ELF)",
                    path = store.name,
                    sizeBytes = store.size,
                    detail = "${abiName(store.name)} · MAUI 8+/9+"
                )
            )
        }

        val appDll = dlls.firstOrNull()?.name
        val blob = blobs.firstOrNull()
        val libStore = libStores.firstOrNull()
        val commands = ArrayList<String>()
        if (appDll != null) {
            val dir = appDll.substringBeforeLast('/', "assemblies")
            commands.add("unzip app.apk '$dir/*' -d extracted")
            commands.add("ilspycmd 'extracted/$appDll' -o decompiled")
        } else if (blob != null) {
            val dir = blob.name.substringBeforeLast('/', "assemblies")
            commands.add("unzip app.apk '$dir/*' -d extracted")
            commands.add("pyxamstore unpack -d 'extracted/$dir/'")
            commands.add("ilspycmd 'out/<your-app>.dll' -o decompiled")
        } else if (libStore != null) {
            commands.add("unzip app.apk '${libStore.name}' -d extracted")
            commands.add("pyxamstore 'extracted/${libStore.name}' -u -o dlls")
            commands.add("ilspycmd 'dlls/<your-app>.dll' -o decompiled")
        } else {
            commands.add("unzip app.apk 'assemblies/*' -d extracted")
            commands.add("ilspycmd 'extracted/assemblies/<your-app>.dll' -o decompiled")
        }

        val steps = ArrayList<String>()
        steps.add("Extract the managed assemblies listed below (plain 'assemblies/*.dll', or an assembly store 'assemblies.blob' + 'assemblies.manifest').")
        if (blob != null && appDll == null) {
            steps.add("Unpack the store with pyxamstore: place assemblies.blob and assemblies.manifest together and run `pyxamstore unpack` (LZ4/XALZ entries are decompressed automatically).")
        } else if (libStore != null && appDll == null) {
            steps.add("For MAUI 8+/9+ assembly-store ELF files, run `pyxamstore '${libStore.name}' -u -o dlls` (or use mauidll / xamarin-decompress) to extract the DLLs.")
        } else {
            steps.add("Open the app DLL (${appDll ?: "assemblies/<your-app>.dll"}) in dnSpy, ILSpy or `ilspycmd`.")
        }
        steps.add("Search for premium/VIP/subscription/license identifiers and the method or boolean flag that decides access.")
        steps.add("Plain app DLLs with simple boolean premium gate methods are auto-patched by the engine scanner (the method body is rewritten to return true); review the candidate methods in dnSpy/ILSpy first.")
        steps.add("For gates that are not simple boolean methods, patch the gate method to return true (or set the premium flag) in dnSpy and save the module.")
        if (appDll == null && (blob != null || libStore != null)) {
            steps.add("Repack the modified DLLs with `pyxamstore pack` from the assemblies.json directory (newer fork: `pyxamstore <blob> <dll_dir> -p -o <out>`), then replace the original blob/manifest or libassemblies blob keeping the exact file names.")
        } else {
            steps.add("Replace the modified DLL inside a copy of the APK, preserving the original entry path.")
        }
        steps.add("If lib/<abi>/libaot-*.so Mono AOT libraries are present, IL edits may be bypassed by AOT code; test with AOT disabled, patch the AOT code, or hook Mono on a device you own.")
        steps.add("Zipalign and re-sign the APK, uninstall the original app (signatures differ), install the patched copy and verify the premium feature.")
        if (managed.isEmpty() && libStores.isEmpty()) {
            steps.add("No assemblies were found in this APK (debug/fast-deployment builds can keep DLLs outside the APK). Use a release build or deploy the assemblies first.")
        }
        return EngineWorkflow(files = files.take(6), commands = commands, steps = steps)
    }

    private fun luaWorkflow(entries: List<EntryInfo>): EngineWorkflow {
        val allLua = entries.filter { isLuaScriptName(it.name) }
        val gameLua = allLua.filter { !isVlcLuaHelper(it.name) }
        val luaFiles = (if (gameLua.isNotEmpty()) gameLua else allLua)
            .sortedWith(
                compareBy<EntryInfo> {
                    when {
                        it.name.substringAfterLast('/').equals("main.lua", ignoreCase = true) -> 0
                        it.name.lowercase(Locale.US).endsWith(".luac") -> 2
                        else -> 1
                    }
                }.thenByDescending { it.size }
            )
        val plain = luaFiles.filter { it.name.lowercase(Locale.US).endsWith(".lua") }
        val compiled = luaFiles.filter { it.name.lowercase(Locale.US).endsWith(".luac") }
        val engines = entries.filter {
            it.name.startsWith("lib/") &&
                it.name.substringAfterLast('/') in setOf(
                    "liblove.so", "libcocos2dlua.so", "libsolar2d.so", "libcorona.so", "libluajit.so"
                )
        }

        val files = ArrayList<EngineWorkflow.EngineFile>()
        for (file in luaFiles.take(4)) {
            val compiledFile = file.name.lowercase(Locale.US).endsWith(".luac")
            files.add(
                EngineWorkflow.EngineFile(
                    role = if (compiledFile) "Compiled Lua bytecode" else "Lua script",
                    path = file.name,
                    sizeBytes = file.size,
                    detail = if (compiledFile) "luac (needs decompiler)" else "plain Lua · auto-patchable gates"
                )
            )
        }
        engines.firstOrNull()?.let { lib ->
            files.add(
                EngineWorkflow.EngineFile(
                    role = "Lua runtime",
                    path = lib.name,
                    sizeBytes = lib.size,
                    detail = abiName(lib.name)
                )
            )
        }

        val firstPlain = plain.firstOrNull()?.name
        val commands = ArrayList<String>()
        commands.add("unzip app.apk 'assets/*.lua' -d extracted")
        if (compiled.isNotEmpty()) {
            commands.add("unluac 'extracted/${compiled.first().name}' > decompiled.lua")
        }
        if (firstPlain != null) {
            commands.add("unzip app.apk '$firstPlain' -d extracted")
        }

        val steps = ArrayList<String>()
        steps.add("Plain .lua scripts are scanned like JS assets: local boolean premium gates are auto-patched in place (the asset scanner lists them).")
        if (compiled.isNotEmpty()) {
            steps.add("Compiled .luac entries (${compiled.take(3).joinToString(", ") { it.name.substringAfterLast('/') }}) are Lua bytecode. Decompile with unluac or luadec (match the Lua version: 5.1/LuaJIT, 5.2-5.4), patch the decoded gate, then recompile with luac or replace the .luac with the plain .lua (the engine loads .lua when .luac is absent).")
        }
        steps.add("Cocos2d-x packs may be XXTEA-encrypted (signature -xxtea or a custom loader). Decrypt first or hook the loader; then edit the script and repack.")
        steps.add("LÖVE games store scripts in the APK assets or inside a .love archive: extract with unzip (a .love is a zip), patch the .lua gate, and repackage with the same layout.")
        steps.add("Solar2D/Corona keeps Lua under assets/ and compiled .luac under assets/; patch the script and re-sign the APK.")
        steps.add("If premium state is validated by a server or a signed store receipt, local script edits may be re-checked.")
        steps.add("Keep the same entry path, zipalign and re-sign the APK, uninstall the original app and install the patched copy.")
        return EngineWorkflow(files = files, commands = commands, steps = steps)
    }

    private fun godotWorkflow(entries: List<EntryInfo>): EngineWorkflow {
        val packs = entries
            .filter { it.name == "assets/project.binary" || isGodotPackName(it.name) }
            .sortedWith(
                compareBy<EntryInfo> { if (it.name == "assets/project.binary") 0 else 1 }
                    .thenByDescending { it.size }
            )
        val engines = entries
            .filter { it.name.startsWith("lib/") && it.name.substringAfterLast('/') == "libgodot_android.so" }
            .sortedWith(compareBy<EntryInfo> { abiPriority(it.name) }.thenByDescending { it.size })

        val files = ArrayList<EngineWorkflow.EngineFile>()
        for (pack in packs.take(2)) {
            val embedded = pack.name == "assets/project.binary"
            files.add(
                EngineWorkflow.EngineFile(
                    role = if (embedded) "Godot 4 project pack" else "Godot PCK archive",
                    path = pack.name,
                    sizeBytes = pack.size,
                    detail = if (embedded) "embedded PCK (project.binary)" else "PCK archive"
                )
            )
        }
        engines.firstOrNull()?.let { lib ->
            files.add(
                EngineWorkflow.EngineFile(
                    role = "Godot engine library",
                    path = lib.name,
                    sizeBytes = lib.size,
                    detail = abiName(lib.name)
                )
            )
        }

        val packPath = packs.firstOrNull()?.name ?: "assets/project.binary"
        val commands = listOf(
            "gdre_tools --headless --list-files=app.apk",
            "gdre_tools --headless --recover=app.apk --output=godot_project",
            "gdre_tools --headless --pck-patch='extracted/$packPath' --patch-file='godot_project/<script>.gd=res://<script>.gd' --output=patched.pck"
        )

        val steps = ArrayList<String>()
        steps.add("Inspect the pack contents with `gdre_tools --headless --list-files=app.apk` (or on '$packPath' after unzipping).")
        steps.add("Recover scripts/scenes with GDRE Tools: `gdre_tools --headless --recover=app.apk --output=godot_project` (add `--scripts-only` for a quick script dump). It supports Godot 2.x/3.x/4.x compiled GDScript.")
        steps.add("If the PCK is encrypted, add `--key=<64-hex>` to GDRE; recover the key first with gore/key-recovery tooling if it is not embedded.")
        steps.add("Search godot_project/**/*.gd for the premium/license identifiers and locate the purchase/entitlement gate (functions, signals or boolean flags).")
        steps.add("Patch the gate in the recovered GDScript (return true / grant access) and test it.")
        if (packPath == "assets/project.binary") {
            steps.add("Repack: open godot_project in the Godot editor version reported by GDRE and export a PCK, or use GDRE `--pck-patch` with the extracted assets/project.binary; keep the output path as assets/project.binary.")
        } else {
            steps.add("Repack: export a PCK from the matching Godot editor, or use GDRE `--pck-patch` on the extracted $packPath, then replace the same entry in the APK copy.")
        }
        steps.add("Keep the original entry path and file name, zipalign and re-sign the APK, uninstall the original app, install the patched copy and verify the feature.")
        steps.add("If the game validates purchases or assets on a server, patching the local GDScript may be re-checked.")
        if (packs.isEmpty()) {
            steps.add("No project.binary or .pck entry was found in the scanned APKs; the pack may be downloaded after first launch or stored in an unselected split.")
        }
        return EngineWorkflow(files = files, commands = commands, steps = steps)
    }

    private fun abiPriority(entryName: String): Int =
        when (entryName.split('/').getOrNull(1) ?: "") {
            "arm64-v8a" -> 0
            "armeabi-v7a" -> 1
            "x86_64" -> 2
            "x86" -> 3
            else -> 4
        }

    private fun abiName(entryName: String): String {
        val abi = entryName.split('/').getOrNull(1)
        return if (abi.isNullOrBlank()) "unknown ABI" else "$abi ABI"
    }

    private fun inspectMetadataHeader(apk: File, entryName: String): String {
        return try {
            ZipFile(apk).use { zip ->
                val entry = zip.getEntry(entryName)
                if (entry == null) {
                    "missing"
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
                            "too small to inspect"
                        } else {
                            val magic = readLeInt(header, 0)
                            val version = readLeInt(header, 4)
                            if (magic == 0xFAB11BAF.toInt()) "header OK · metadata v$version"
                            else "non-standard header (encrypted/obfuscated?)"
                        }
                    }
                }
            }
        } catch (_: Throwable) {
            "unreadable"
        }
    }

    private fun readLeInt(buf: ByteArray, offset: Int): Int =
        (buf[offset].toInt() and 0xFF) or
            ((buf[offset + 1].toInt() and 0xFF) shl 8) or
            ((buf[offset + 2].toInt() and 0xFF) shl 16) or
            ((buf[offset + 3].toInt() and 0xFF) shl 24)

    private fun android() = AppProfile(
        AppProfile.Engine.ANDROID,
        "Native Android",
        "Dex-based app — the analyzer and surgical auto-patcher apply directly.",
        emptyList(),
        dexPatchable = true
    )
}

/** Framework/runtime assemblies that carry no app gate logic (System.*, Mono.*, Xamarin.*, ...). */
internal fun isFrameworkManagedAssembly(entryName: String): Boolean {
    val base = entryName.substringAfterLast('/').lowercase(Locale.US)
    if (!base.endsWith(".dll")) return false
    val prefixes = listOf(
        "system.", "mono.", "xamarin.", "java.", "javax.", "android.", "androidx.",
        "google.", "kotlin.", "microsoft.", "newtonsoft.", "squareup.", "okhttp",
        "skia", "sqlite", "reactive", "rx.", "com.google", "com.android",
        "fsharp.", "netstandard", "mscorlib", "facades", "windows.",
        "unityengine", "unity."
    )
    return prefixes.any { base.startsWith(it) }
}
