package com.apkpatcher.analyzer

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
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
            name.startsWith("assets/bin/Data/Managed/") ||
            name.startsWith("assets/flutter_assets/") ||
            name.startsWith("assets/www/") ||
            name == "assets/index.android.bundle" ||
            name == "assets/project.binary"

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
            hasLib("/libmonodroid.so") || hasLib("/libmonosgen-2.0.so") || hasPrefix("assemblies/") ->
                AppProfile(
                    AppProfile.Engine.XAMARIN,
                    "Xamarin / .NET",
                    "Managed code ships as .NET assemblies.",
                    listOf(
                        "Dex findings are only the Mono runtime bootstrap.",
                        "Patch the .NET assemblies with a managed-code editor on a copy you own, then re-sign."
                    ),
                    dexPatchable = false
                )
            hasLib("/libgodot_android.so") || hasExact("assets/project.binary") ->
                AppProfile(
                    AppProfile.Engine.GODOT,
                    "Godot",
                    "Scripts and scenes ship in the PCK data archive, not in dex.",
                    listOf("Patch the PCK archive (assets/project.binary or *.pck) on a copy you own."),
                    dexPatchable = false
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
