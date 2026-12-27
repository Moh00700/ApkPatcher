package com.apkpatcher.analyzer

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * One small synthetic APK per engine profile: checks that the profile
 * detector, the engine workflow scanner and the asset scanner agree on each
 * engine's expected files, as a guard against regressions in engine support.
 */
class EngineFixtureTest {

    private fun buildApk(dir: File, name: String, entries: Map<String, ByteArray>): File {
        val apk = File(dir, name)
        ZipOutputStream(apk.outputStream()).use { zip ->
            entries.forEach { (path, bytes) ->
                zip.putNextEntry(ZipEntry(path))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        return apk
    }

    private fun dotNetFixture(): ByteArray = checkNotNull(
        javaClass.classLoader?.getResourceAsStream("dotnet/gate-assembly.dll")
    ) { "Missing test fixture dotnet/gate-assembly.dll" }.use { it.readBytes() }

    private fun tempDir(prefix: String): File =
        Files.createTempDirectory(prefix).toFile()

    private fun leInt(value: Int): ByteArray = byteArrayOf(
        (value and 0xFF).toByte(),
        ((value shr 8) and 0xFF).toByte(),
        ((value shr 16) and 0xFF).toByte(),
        ((value shr 24) and 0xFF).toByte()
    )

    @Test
    fun unityIl2cppFixtureFindsMetadataIdentifiers() = runBlocking {
        val dir = tempDir("fixture-unity-il2cpp")
        try {
            val metadata = ByteArrayOutputStream().apply {
                write(leInt(0xFAB11BAF.toInt()))
                write(leInt(29))
                write(byteArrayOf(0))
                write("isPremium\u0000purchaseLicense\u0000paywall\u0000".toByteArray(Charsets.UTF_8))
            }.toByteArray()
            val apk = buildApk(
                dir, "unity-il2cpp.apk",
                mapOf(
                    "AndroidManifest.xml" to byteArrayOf(0),
                    "assets/bin/Data/Managed/Metadata/global-metadata.dat" to metadata,
                    "lib/arm64-v8a/libil2cpp.so" to byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())
                )
            )
            assertEquals(AppProfile.Engine.UNITY_IL2CPP, AppProfiler.profile(apk).engine)
            val findings = EngineWorkflowScanner.scan(
                listOf(apk), AppProfile.Engine.UNITY_IL2CPP
            )
            assertTrue(
                "expected UNITY_METADATA finding, got $findings",
                findings.any { it.type == AnalysisResult.Type.UNITY_METADATA }
            )
            assertTrue(
                "metadata header version missing in evidence",
                findings.first().evidence.any { it.contains("metadata v29") }
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun unityMonoFixtureFindsPatchableGateMethod() = runBlocking {
        val dir = tempDir("fixture-unity-mono")
        try {
            val apk = buildApk(
                dir, "unity-mono.apk",
                mapOf(
                    "AndroidManifest.xml" to byteArrayOf(0),
                    "assets/bin/Data/Managed/Assembly-CSharp.dll" to dotNetFixture()
                )
            )
            assertEquals(AppProfile.Engine.UNITY_MONO, AppProfiler.profile(apk).engine)
            val findings = EngineWorkflowScanner.scan(
                listOf(apk), AppProfile.Engine.UNITY_MONO
            )
            val gate = findings.firstOrNull { it.method == "IsPremium" }
            assertNotNull("expected IsPremium gate finding, got $findings", gate)
            assertTrue("Unity Mono gate must be auto-patchable", gate!!.patchable)
            assertEquals(DotNetAssemblyPatcher.PATCH_ENGINE, gate.patchEngine)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun flutterFixtureFindsKernelIdentifiers() = runBlocking {
        val dir = tempDir("fixture-flutter")
        try {
            val apk = buildApk(
                dir, "flutter.apk",
                mapOf(
                    "AndroidManifest.xml" to byteArrayOf(0),
                    "assets/flutter_assets/kernel_blob.bin" to
                        "isPremium\u0000paywall\u0000subscription\u0000".toByteArray(Charsets.UTF_8),
                    "lib/arm64-v8a/libflutter.so" to byteArrayOf(1, 2, 3)
                )
            )
            assertEquals(AppProfile.Engine.FLUTTER, AppProfiler.profile(apk).engine)
            val findings = EngineWorkflowScanner.scan(listOf(apk), AppProfile.Engine.FLUTTER)
            assertTrue(
                "expected FLUTTER_SNAPSHOT finding, got $findings",
                findings.any { it.type == AnalysisResult.Type.FLUTTER_SNAPSHOT }
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun xamarinFixtureFindsPatchableGateMethod() = runBlocking {
        val dir = tempDir("fixture-xamarin")
        try {
            val apk = buildApk(
                dir, "xamarin.apk",
                mapOf(
                    "AndroidManifest.xml" to byteArrayOf(0),
                    "assemblies/App.dll" to dotNetFixture()
                )
            )
            assertEquals(AppProfile.Engine.XAMARIN, AppProfiler.profile(apk).engine)
            val findings = EngineWorkflowScanner.scan(listOf(apk), AppProfile.Engine.XAMARIN)
            val gate = findings.firstOrNull { it.method == "IsPremium" }
            assertNotNull("expected IsPremium gate finding, got $findings", gate)
            assertTrue("Xamarin gate must be auto-patchable", gate!!.patchable)
            assertEquals(AnalysisResult.Type.XAMARIN_ASSEMBLY, gate.type)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun godotFixtureFindsScriptAndTokens() = runBlocking {
        val dir = tempDir("fixture-godot")
        try {
            val apk = buildApk(
                dir, "godot.apk",
                mapOf(
                    "AndroidManifest.xml" to byteArrayOf(0),
                    "assets/project.binary" to
                        "res://gate.gd\u0000isPremium\u0000purchase_unlock\u0000".toByteArray(Charsets.UTF_8)
                )
            )
            assertEquals(AppProfile.Engine.GODOT, AppProfiler.profile(apk).engine)
            val findings = EngineWorkflowScanner.scan(listOf(apk), AppProfile.Engine.GODOT)
            assertTrue(
                "expected GODOT_SCRIPT finding, got $findings",
                findings.any {
                    it.type == AnalysisResult.Type.GODOT_SCRIPT &&
                        it.evidence.any { line -> line.contains("res://gate.gd") }
                }
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun unrealFixtureFindsPak() = runBlocking {
        val dir = tempDir("fixture-unreal")
        try {
            val apk = buildApk(
                dir, "unreal.apk",
                mapOf(
                    "AndroidManifest.xml" to byteArrayOf(0),
                    "assets/Content/Paks/pakchunk0-Android_ASTC.pak" to byteArrayOf(1, 2, 3, 4)
                )
            )
            assertEquals(AppProfile.Engine.UNREAL, AppProfiler.profile(apk).engine)
            val findings = EngineWorkflowScanner.scan(listOf(apk), AppProfile.Engine.UNREAL)
            assertTrue(
                "expected UNREAL_PAK finding, got $findings",
                findings.any { it.type == AnalysisResult.Type.UNREAL_PAK }
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun reactNativePlainJsFixtureFindsGate() = runBlocking {
        val dir = tempDir("fixture-react-native")
        try {
            val apk = buildApk(
                dir, "rn.apk",
                mapOf(
                    "AndroidManifest.xml" to byteArrayOf(0),
                    "assets/index.android.bundle" to
                        "function check(){ if (isPremium===!1) { showPaywall(); } }"
                            .toByteArray(Charsets.UTF_8)
                )
            )
            assertEquals(AppProfile.Engine.REACT_NATIVE, AppProfiler.profile(apk).engine)
            val findings = AssetGateScanner.scan(apk)
            val gate = findings.firstOrNull { it.assetToken == "isPremium" }
            assertNotNull("expected isPremium finding, got $findings", gate)
            assertTrue("plain JS gate must be auto-patchable", gate!!.patchable)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun cordovaFixtureIsProfiled() = runBlocking {
        val dir = tempDir("fixture-cordova")
        try {
            val apk = buildApk(
                dir, "cordova.apk",
                mapOf(
                    "AndroidManifest.xml" to byteArrayOf(0),
                    "assets/www/index.html" to "<html></html>".toByteArray(Charsets.UTF_8),
                    "assets/www/cordova.js" to "// cordova".toByteArray(Charsets.UTF_8)
                )
            )
            assertEquals(AppProfile.Engine.CORDOVA, AppProfiler.profile(apk).engine)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun luaFixtureFindsGate() = runBlocking {
        val dir = tempDir("fixture-lua")
        try {
            val apk = buildApk(
                dir, "lua.apk",
                mapOf(
                    "AndroidManifest.xml" to byteArrayOf(0),
                    "assets/game.lua" to
                        "local isPremium = false\nif not isPremium then showPaywall() end"
                            .toByteArray(Charsets.UTF_8)
                )
            )
            assertEquals(AppProfile.Engine.LUA, AppProfiler.profile(apk).engine)
            val findings = AssetGateScanner.scan(apk)
            val gate = findings.firstOrNull { it.assetToken == "isPremium" }
            assertNotNull("expected isPremium finding, got $findings", gate)
            assertTrue("plain Lua gate must be auto-patchable", gate!!.patchable)
            assertEquals("lua", gate.patchEngine)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun vlcLuaHelpersDoNotMarkAppAsLuaEngine() = runBlocking {
        val dir = tempDir("fixture-vlc-lua")
        try {
            val apk = buildApk(
                dir, "vlc-app.apk",
                mapOf(
                    "AndroidManifest.xml" to byteArrayOf(0),
                    "assets/lua/playlist/bbc_co_uk.lua" to "-- playlist\nlocal isPremium = false\n".toByteArray(Charsets.UTF_8),
                    "assets/lua/meta/art/00_musicbrainz.lua" to "-- meta\n".toByteArray(Charsets.UTF_8)
                )
            )
            assertEquals(AppProfile.Engine.ANDROID, AppProfiler.profile(apk).engine)
            val findings = AssetGateScanner.scan(apk)
            assertTrue(
                "stock VLC Lua helpers must not produce Lua findings: $findings",
                findings.none { it.assetPath.orEmpty().lowercase().startsWith("assets/lua/") }
            )
        } finally {
            dir.deleteRecursively()
        }
    }
}
