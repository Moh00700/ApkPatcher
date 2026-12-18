package com.apkpatcher.analyzer

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.Locale
import java.util.zip.ZipFile

data class EngineWorkflow(
    val files: List<EngineFile> = emptyList(),
    val commands: List<String> = emptyList(),
    val steps: List<String> = emptyList()
) {
    data class EngineFile(
        val role: String = "",
        val path: String = "",
        val sizeBytes: Long = 0L,
        val detail: String = ""
    )
}

data class AppProfile(
    val engine: Engine,
    val label: String,
    val summary: String,
    val notes: List<String>,
    val dexPatchable: Boolean,
    /** Nullable so history JSON saved before workflows were added still loads. */
    val workflow: EngineWorkflow? = null
) {
    enum class Engine { ANDROID, UNITY_IL2CPP, UNITY_MONO, FLUTTER, REACT_NATIVE, CORDOVA, XAMARIN, GODOT }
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
            name == "assets/project.binary" ||
            isGodotPackName(name)

    private fun isGodotPackName(name: String): Boolean =
        name.endsWith(".pck", ignoreCase = true) &&
            (name.startsWith("assets/") || !name.contains('/'))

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
                        "Patch the managed DLL with a .NET editor on a copy you own, then re-sign the APK."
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
            hasLib("/libhermes.so") || hasLib("/libreactnativejni.so") ||
                hasExact("assets/index.android.bundle") ->
                AppProfile(
                    AppProfile.Engine.REACT_NATIVE,
                    "React Native",
                    "App logic ships in assets/index.android.bundle (Hermes bytecode or plain JS).",
                    listOf(
                        "The gate is usually in the JS bundle, not in dex.",
                        "Plain JS bundles can be patched as text; Hermes bytecode needs a Hermes-aware tool."
                    ),
                    dexPatchable = true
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
                        "Patch the .NET assemblies with a managed-code editor (dnSpy/ILSpy) or unpack the assembly store with pyxamstore, then re-sign."
                    ),
                    dexPatchable = false,
                    workflow = xamarinWorkflow(entries)
                )
            else -> android()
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

        val gameDll = managed.firstOrNull()?.name ?: "assets/bin/Data/Managed/Assembly-CSharp.dll"
        val commands = listOf(
            "unzip app.apk 'assets/bin/Data/Managed/*' -d extracted",
            "ilspycmd 'extracted/assets/bin/Data/Managed/Assembly-CSharp.dll' -o decompiled"
        )

        val steps = ArrayList<String>()
        steps.add("Extract the managed DLLs (files listed below); game logic is usually in Assembly-CSharp.dll.")
        steps.add("Open the DLL in dnSpy or ILSpy (or run ilspycmd) and search for premium/VIP/license methods and the flags that gate features.")
        steps.add("Patch the method to return true (or set the premium flag) in dnSpy, then save the modified module.")
        steps.add("Replace the DLL inside the APK, re-sign the APK, uninstall the original app and install the patched copy, then verify the premium feature.")
        steps.add("Dex findings are separate and auto-patchable; managed DLL edits are manual and only for copies you own.")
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
        steps.add("Patch the gate method to return true (or set the premium flag) in dnSpy and save the module.")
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
        "fsharp.", "netstandard", "mscorlib", "facades", "windows."
    )
    return prefixes.any { base.startsWith(it) }
}
