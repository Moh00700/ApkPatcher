package com.apkpatcher.analyzer

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.zip.ZipFile

data class AppProfile(
    val engine: Engine,
    val label: String,
    val summary: String,
    val notes: List<String>,
    val dexPatchable: Boolean
) {
    enum class Engine { ANDROID, UNITY_IL2CPP, UNITY_MONO, FLUTTER, REACT_NATIVE, CORDOVA, XAMARIN, GODOT }
}

/**
 * Fingerprints the app engine from the APK's native libraries and asset layout.
 * Dex scanning is only meaningful for native Android (and partially RN/Cordova);
 * for Unity / Flutter / Xamarin / Godot the gate lives outside the dex files.
 */
object AppProfiler {
    suspend fun profile(apk: File): AppProfile = withContext(Dispatchers.IO) { detect(apk) }

    private fun detect(apk: File): AppProfile {
        val names = try {
            ZipFile(apk).use { zip -> zip.entries().asSequence().map { it.name }.toList() }
        } catch (_: Exception) {
            return android()
        }

        fun hasPrefix(prefix: String) = names.any { it.startsWith(prefix) }
        fun hasExact(name: String) = names.any { it == name }
        fun hasLib(fragment: String) = names.any { it.startsWith("lib/") && it.endsWith(fragment) }

        return when {
            hasLib("/libil2cpp.so") ||
                hasExact("assets/bin/Data/Managed/Metadata/global-metadata.dat") ||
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
                    dexPatchable = false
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
                    dexPatchable = false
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
                    dexPatchable = false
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

    private fun android() = AppProfile(
        AppProfile.Engine.ANDROID,
        "Native Android",
        "Dex-based app — the analyzer and surgical auto-patcher apply directly.",
        emptyList(),
        dexPatchable = true
    )
}
