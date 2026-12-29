package com.apkpatcher.patcher

import android.app.Application
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.ApkAnalyzer
import com.apkpatcher.util.ApkContainer
import kotlinx.coroutines.runBlocking
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.builder.MutableMethodImplementation
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x
import org.jf.dexlib2.builder.instruction.BuilderInstruction11n
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c
import org.jf.dexlib2.builder.instruction.BuilderInstruction22c
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c
import org.jf.dexlib2.iface.Method
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction
import org.jf.dexlib2.immutable.ImmutableClassDef
import org.jf.dexlib2.immutable.ImmutableMethod
import org.jf.dexlib2.immutable.ImmutableMethodParameter
import org.jf.dexlib2.immutable.reference.ImmutableFieldReference
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference
import org.jf.dexlib2.immutable.reference.ImmutableStringReference
import org.jf.dexlib2.immutable.reference.ImmutableTypeReference
import org.jf.dexlib2.writer.pool.DexPool
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import org.jf.dexlib2.Opcode as DexOpcode

/**
 * End-to-end regression test: synthetic APK -> container import ->
 * analyzer -> plan -> patch -> sign -> re-parse. Covers the direct
 * gate path (AppGate) and caller-side patching (SdkGate via Caller).
 * Signing uses the committed test-only PKCS12 (password "testpass")
 * imported through the same path the app exposes to users.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class EndToEndPatchTest {

    @Test
    fun analyzePlanPatchOnSyntheticApk() = runBlocking {
        val context = org.robolectric.RuntimeEnvironment.getApplication()
        val dir = Files.createTempDirectory("e2e-patch").toFile()
        try {
            val apk = File(dir, "sample.apk")
            writeSyntheticApk(apk)

            val bundle = ApkContainer.open(apk, dir)
            val results = ArrayList<AnalysisResult>()
            ApkAnalyzer.scan(bundle.base, includeThirdParty = true) { results.add(it) }

            val appGate = results.firstOrNull { it.methodSignature.contains("AppGate") }
            val sdkGate = results.firstOrNull { it.methodSignature.contains("SdkGate") }
            assertNotNull("AppGate finding missing: $results", appGate)
            assertNotNull("SdkGate finding missing: $results", sdkGate)
            assertTrue("AppGate must be directly patchable", appGate!!.patchable)
            assertTrue("SdkGate must be caller-patchable", sdkGate!!.callerPatchable)
            assertTrue("SdkGate must be patchable via caller side", sdkGate.patchable)
            assertTrue("AppGate must be recommended for auto-select", appGate!!.autoSelect)
            assertTrue("SdkGate must be recommended for auto-select", sdkGate!!.autoSelect)

            val plans = ApkPatcher.plan(context, bundle.base, results)
            val appPlan = plans.firstOrNull { it.signature == appGate.methodSignature }
            val sdkPlan = plans.firstOrNull { it.signature == sdkGate.methodSignature }
            assertNotNull("no plan for AppGate: $plans", appPlan)
            assertTrue(appPlan!!.applicable)
            assertNotNull("no plan for SdkGate: $plans", sdkPlan)
            assertTrue(sdkPlan!!.applicable)
            assertEquals(ApkPatcher.Strategy.CALLER_SIDE_TRUE, sdkPlan.strategy)

            val p12 = javaClass.getResourceAsStream("/test-signing.pkcs12")!!.readBytes()
            DeviceApkSigner.importPkcs12(p12, "testpass")
            try {
                val out = File(dir, "patched.apk")
                val report = ApkPatcher.patch(
                    context, bundle.base, out, results,
                    renameTo = null, newPackage = null
                ) { }
                assertTrue("patched apk missing", out.isFile)
                assertTrue(
                    "AppGate not in applied: ${report.applied}",
                    report.applied.any { it.contains("AppGate") }
                )
                assertTrue(
                    "Caller not in applied: ${report.applied}",
                    report.applied.any { it.contains("Caller") && it.contains("CALLER_SIDE_TRUE") }
                )
                assertTrue(
                    "post-patch alignment check missing: ${report.verification}",
                    report.verification.any { it.startsWith("alignment ok") }
                )

                // Re-parse the patched dex and inspect both rewrites.
                val dexBytes = ZipFile(out).use { zip ->
                    val entry = zip.getEntry("classes.dex")!!
                    zip.getInputStream(entry).readBytes()
                }
                val dexFile = File(dir, "patched.dex").apply { writeBytes(dexBytes) }
                val dex = org.jf.dexlib2.DexFileFactory.loadDexFile(
                    dexFile, org.jf.dexlib2.Opcodes.getDefault()
                )
                fun methodOf(classType: String, name: String): Method =
                    dex.classes.first { it.type == classType }
                        .methods.first { it.name == name }

                val appGateImpl = methodOf("Ltest/app/AppGate;", "isPremium")
                    .implementation!!.instructions.toList()
                val firstConst = appGateImpl.first { it is NarrowLiteralInstruction }
                assertEquals(1, (firstConst as NarrowLiteralInstruction).narrowLiteral)

                val callerImpl = methodOf("Ltest/app/Caller;", "checkPremium")
                    .implementation!!.instructions.toList()
                assertEquals(DexOpcode.CONST_4, callerImpl[1].opcode)
                assertEquals(
                    1,
                    (callerImpl[1] as NarrowLiteralInstruction).narrowLiteral
                )
            } finally {
                DeviceApkSigner.clearImported()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun repackPreservesStoredRawEntries() = runBlocking {
        // Nabaa 21.9 regression: res/raw/click_sound.mp3 is STORED in the
        // original APK so MediaPlayer.create(resId) can mmap it. Repacking it
        // DEFLATED crashed onboarding with "probably compressed".
        val context = org.robolectric.RuntimeEnvironment.getApplication()
        val dir = Files.createTempDirectory("e2e-stored-raw").toFile()
        try {
            val apk = File(dir, "sample.apk")
            val mp3 = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)
            val dex = dexBytes(
                listOf(
                    ImmutableClassDef(
                        "Ltest/app/AppGate;", 0x1, "Ljava/lang/Object;", emptyList(), null,
                        emptySet(), emptyList(),
                        listOf(boolGateMethod("Ltest/app/AppGate;", "isPremium"))
                    )
                )
            )
            ZipOutputStream(apk.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(minimalBinaryManifest("test.app")); zip.closeEntry()
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(dex); zip.closeEntry()
                val rawEntry = ZipEntry("res/raw/click_sound.mp3").apply {
                    method = ZipEntry.STORED
                    size = mp3.size.toLong()
                    crc = java.util.zip.CRC32().apply { update(mp3) }.value
                }
                zip.putNextEntry(rawEntry)
                zip.write(mp3); zip.closeEntry()
            }

            val bundle = ApkContainer.open(apk, dir)
            val results = ArrayList<AnalysisResult>()
            ApkAnalyzer.scan(bundle.base, includeThirdParty = true) { results.add(it) }
            assertTrue(
                "AppGate finding missing: $results",
                results.any { it.methodSignature.contains("AppGate") }
            )

            val p12 = javaClass.getResourceAsStream("/test-signing.pkcs12")!!.readBytes()
            DeviceApkSigner.importPkcs12(p12, "testpass")
            try {
                val out = File(dir, "patched.apk")
                val report = ApkPatcher.patch(
                    context, bundle.base, out, results,
                    renameTo = null, newPackage = null
                ) { }
                assertTrue(
                    "AppGate not in applied: ${report.applied}",
                    report.applied.any { it.contains("AppGate") }
                )
                ZipFile(out).use { zip ->
                    val entry = zip.getEntry("res/raw/click_sound.mp3")!!
                    assertEquals(ZipEntry.STORED, entry.method)
                    val bytes = zip.getInputStream(entry).readBytes()
                    assertTrue(mp3.contentEquals(bytes))
                }
            } finally {
                DeviceApkSigner.clearImported()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun bundlePatchPreservesEntryNamesAndPatchesBase() = runBlocking {
        val context = org.robolectric.RuntimeEnvironment.getApplication()
        val dir = Files.createTempDirectory("e2e-bundle").toFile()
        try {
            // Base: AppGate + Caller. Split: SdkGate (gate in another APK
            // than its caller — caller-side detection is per-APK today).
            val baseApk = File(dir, "base.apk")
            val splitApk = File(dir, "split_config.arm64_v8a.apk")
            writeZipApk(
                baseApk,
                dexBytes(
                    listOf(
                        gateClass("Ltest/app/AppGate;"),
                        callerClass()
                    )
                )
            )
            writeZipApk(
                splitApk,
                dexBytes(listOf(gateClass("Ltest/sdk/SdkGate;")))
            )
            val bundleFile = File(dir, "sample.apks")
            ZipOutputStream(bundleFile.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("base.apk"))
                zip.write(baseApk.readBytes()); zip.closeEntry()
                zip.putNextEntry(ZipEntry("split_config.arm64_v8a.apk"))
                zip.write(splitApk.readBytes()); zip.closeEntry()
            }

            val bundle = ApkContainer.open(bundleFile, dir)
            val results = ArrayList<AnalysisResult>()
            ApkAnalyzer.scanBundle(bundle.allApks, includeThirdParty = true) { results.add(it) }

            val appGate = results.first { it.methodSignature.contains("AppGate") }
            val sdkGate = results.first { it.methodSignature.contains("SdkGate") }
            assertTrue(appGate.patchable)
            // Cross-APK detection: Caller (base) invoking SdkGate (split)
            // is pooled by scanBundle, so the SDK gate is caller-patchable.
            assertTrue(sdkGate.callerPatchable)
            assertTrue(sdkGate.patchable)

            val p12 = javaClass.getResourceAsStream("/test-signing.pkcs12")!!.readBytes()
            DeviceApkSigner.importPkcs12(p12, "testpass")
            try {
                val outDir = File(dir, "out").apply { mkdirs() }
                val report = ApkPatcher.patchBundle(
                    context, bundle.base, bundle.splits, outDir, results,
                    renameTo = null, newPackage = null, outputStem = "sample"
                ) { }
                assertTrue(report.archive.name.startsWith("sample-patched-"))
                assertTrue(report.archive.name.endsWith(".apks"))
                val entryNames = ZipFile(report.archive).use { zip ->
                    zip.entries().toList().map { it.name }
                }
                assertEquals(
                    listOf("base.apk", "split_config.arm64_v8a.apk"),
                    entryNames
                )
                assertTrue(
                    "caller-side patch missing: ${report.report.applied}",
                    report.report.applied.any {
                        it.contains("Caller") && it.contains("CALLER_SIDE_TRUE")
                    }
                )
                // Patched base dex: Caller result forced true at the invoke.
                fun dexFromArchiveEntry(entryName: String): org.jf.dexlib2.iface.DexFile {
                    val nested = ZipFile(report.archive).use { zip ->
                        val entry = zip.getEntry(entryName)!!
                        zip.getInputStream(entry).readBytes()
                    }
                    val nestedFile = File(dir, entryName).apply { writeBytes(nested) }
                    return ZipFile(nestedFile).use { zip ->
                        val dexEntry = zip.getEntry("classes.dex")!!
                        val dexOut = File(dir, entryName + ".dex")
                        dexOut.writeBytes(zip.getInputStream(dexEntry).readBytes())
                        org.jf.dexlib2.DexFileFactory.loadDexFile(
                            dexOut, org.jf.dexlib2.Opcodes.getDefault()
                        )
                    }
                }
                val patchedBase = dexFromArchiveEntry("base.apk")
                val callerImpl = patchedBase.classes
                    .first { it.type == "Ltest/app/Caller;" }
                    .methods.first { it.name == "checkPremium" }
                    .implementation!!.instructions.toList()
                assertEquals(DexOpcode.CONST_4, callerImpl[1].opcode)
                assertEquals(
                    1,
                    (callerImpl[1] as NarrowLiteralInstruction).narrowLiteral
                )
                // SDK split untouched: gate still returns const 0 there.
                val patchedSplit = dexFromArchiveEntry("split_config.arm64_v8a.apk")
                val sdkImpl = patchedSplit.classes
                    .first { it.type == "Ltest/sdk/SdkGate;" }
                    .methods.first { it.name == "isPremium" }
                    .implementation!!.instructions.toList()
                assertEquals(
                    0,
                    (sdkImpl.first { it is NarrowLiteralInstruction }
                        as NarrowLiteralInstruction).narrowLiteral
                )
            } finally {
                DeviceApkSigner.clearImported()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun plainJsAssetIsRewrittenEndToEnd() = runBlocking {
        val context = org.robolectric.RuntimeEnvironment.getApplication()
        val dir = Files.createTempDirectory("e2e-js").toFile()
        try {
            val apk = File(dir, "js.apk")
            val js = "function check(){ if (isPremium===!1) { showPaywall(); } }"
            ZipOutputStream(apk.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(minimalBinaryManifest("test.app")); zip.closeEntry()
                zip.putNextEntry(ZipEntry("assets/index.android.bundle"))
                zip.write(js.toByteArray(Charsets.UTF_8)); zip.closeEntry()
            }
            val findings = com.apkpatcher.analyzer.AssetGateScanner.scan(apk)
            val finding = findings.firstOrNull { it.assetToken == "isPremium" }
            assertNotNull("JS finding missing: $findings", finding)
            assertTrue(finding!!.patchable)

            val p12 = javaClass.getResourceAsStream("/test-signing.pkcs12")!!.readBytes()
            DeviceApkSigner.importPkcs12(p12, "testpass")
            try {
                val out = File(dir, "patched.apk")
                ApkPatcher.patch(context, apk, out, listOf(finding), null, null) { }
                val patchedJs = ZipFile(out).use { zip ->
                    val entry = zip.getEntry("assets/index.android.bundle")!!
                    String(zip.getInputStream(entry).readBytes(), Charsets.UTF_8)
                }
                assertTrue(patchedJs.contains("if (false)"))
            } finally {
                DeviceApkSigner.clearImported()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun plainLuaAssetIsDetectedAndRewrittenEndToEnd() = runBlocking {
        val context = org.robolectric.RuntimeEnvironment.getApplication()
        val dir = Files.createTempDirectory("e2e-lua").toFile()
        try {
            val apk = File(dir, "lua.apk")
            val lua = """
                local isPremium = false
                function checkPremium()
                  if not isPremium then
                    showPaywall()
                  end
                end
            """.trimIndent()
            ZipOutputStream(apk.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(minimalBinaryManifest("test.app")); zip.closeEntry()
                zip.putNextEntry(ZipEntry("assets/src/game.lua"))
                zip.write(lua.toByteArray(Charsets.UTF_8)); zip.closeEntry()
            }
            val profile = com.apkpatcher.analyzer.AppProfiler.profile(apk)
            assertEquals(com.apkpatcher.analyzer.AppProfile.Engine.LUA, profile.engine)

            val findings = com.apkpatcher.analyzer.AssetGateScanner.scan(apk)
            val finding = findings.firstOrNull { it.assetToken == "isPremium" }
            assertNotNull("Lua finding missing: $findings", finding)
            assertTrue("Lua finding must be auto-patchable", finding!!.patchable)
            assertEquals("Lua", finding.className)
            assertEquals("assets/src/game.lua", finding.assetPath)

            val plans = ApkPatcher.plan(context, apk, listOf(finding))
            val plan = plans.firstOrNull { it.signature == finding.methodSignature }
            assertNotNull("no Lua plan: $plans", plan)
            assertEquals("Lua", plan!!.className)
            assertEquals("LUA", plan.returnType)
            assertTrue("Lua plan must be applicable: $plan", plan.applicable)

            val p12 = javaClass.getResourceAsStream("/test-signing.pkcs12")!!.readBytes()
            DeviceApkSigner.importPkcs12(p12, "testpass")
            try {
                val out = File(dir, "patched.apk")
                ApkPatcher.patch(context, apk, out, listOf(finding), null, null) { }
                val patchedLua = ZipFile(out).use { zip ->
                    val entry = zip.getEntry("assets/src/game.lua")!!
                    String(zip.getInputStream(entry).readBytes(), Charsets.UTF_8)
                }
                assertTrue(patchedLua.contains("local isPremium = true"))
                assertTrue(patchedLua.contains("if false then"))
            } finally {
                DeviceApkSigner.clearImported()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun hermesAssetGetterIsFlippedEndToEnd() = runBlocking {
        val context = org.robolectric.RuntimeEnvironment.getApplication()
        val dir = Files.createTempDirectory("e2e-hermes").toFile()
        try {
            // v99: GetByIdLong r1,r0,u8=0,id=0 (u32 operand at +4);
            // LoadConstFalse r0; Ret r0 — single walker-verified site.
            val code = byteArrayOf(70, 1, 0, 0, 0, 0, 0, 0, 150.toByte(), 0, 118, 0)
            val hbc = buildHbc99(listOf("isPremium"), listOf(code))
            val apk = File(dir, "hermes.apk")
            ZipOutputStream(apk.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(minimalBinaryManifest("test.app")); zip.closeEntry()
                zip.putNextEntry(ZipEntry("assets/index.android.bundle"))
                zip.write(hbc); zip.closeEntry()
            }
            val findings = com.apkpatcher.analyzer.AssetGateScanner.scan(apk)
            val finding = findings.firstOrNull { it.method == "isPremium" }
            assertNotNull("Hermes finding missing: $findings", finding)
            assertTrue(
                "Hermes finding must be auto-patchable: ${finding!!.patchEngine}",
                finding.patchable
            )
            val plans = ApkPatcher.plan(context, apk, listOf(finding))
            val plan = plans.firstOrNull { it.signature == finding.methodSignature }
            assertNotNull("no Hermes plan: $plans", plan)
            val hermesPlan = plan!!
            assertTrue("Hermes plan must be applicable: $hermesPlan", hermesPlan.applicable)
            assertEquals(ApkPatcher.Strategy.ASSET_REWRITE, hermesPlan.strategy)
            assertEquals("Hermes Bytecode", hermesPlan.className)
            assertEquals("HBC", hermesPlan.returnType)

            val p12 = javaClass.getResourceAsStream("/test-signing.pkcs12")!!.readBytes()
            DeviceApkSigner.importPkcs12(p12, "testpass")
            try {
                val out = File(dir, "patched.apk")
                ApkPatcher.patch(context, apk, out, listOf(finding), null, null) { }
                val patchedHbc = ZipFile(out).use { zip ->
                    val entry = zip.getEntry("assets/index.android.bundle")!!
                    zip.getInputStream(entry).readBytes()
                }
                val reparsed = com.apkpatcher.analyzer.HermesBytecode.parse(patchedHbc)!!
                val fn = reparsed.functions.single()
                // LoadConstFalse sits right after the 8-byte GetByIdLong.
                assertEquals(149, patchedHbc[fn.bytecodeOffset + 8].toInt() and 0xFF)
                assertEquals(118, patchedHbc[fn.bytecodeOffset + 10].toInt() and 0xFF)
                assertTrue(
                    com.apkpatcher.analyzer.HermesBytecode
                        .findLoadConstFalseSites(patchedHbc, reparsed, fn.index).isEmpty()
                )
            } finally {
                DeviceApkSigner.clearImported()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun signingLegacyMinSdkApkVerifies() {
        // Regression history: forcing signer minSdk=26 made apksig pick
        // SHA-256 v1 for legacy APKs (verifier rejects it for API 9-17,
        // a signer-level error invisible in Result.errors); using the raw
        // manifest minSdk (16 here, 1 for splits) makes it pick SHA1withRSA,
        // which fails to sign on modern Android providers. The signer now
        // floors the engine at 18 (SHA-256), so signing succeeds and v2/v3
        // verify; v1 may be flagged unsupported for API 16-17 only, which
        // verifyApk accepts as a v1-only failure on modern Android.
        val dir = Files.createTempDirectory("legacy-sign").toFile()
        try {
            val unsigned = File(dir, "legacy.apk")
            ZipOutputStream(unsigned.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(minimalBinaryManifest("test.app", minSdkVersion = 16))
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(byteArrayOf(0x64, 0x65, 0x78, 0x0a))
                zip.closeEntry()
            }
            val p12 = javaClass.getResourceAsStream("/test-signing.pkcs12")!!.readBytes()
            DeviceApkSigner.importPkcs12(p12, "testpass")
            try {
                val signed = File(dir, "legacy-signed.apk")
                DeviceApkSigner.sign(unsigned, signed)
                val result = com.android.apksig.ApkVerifier.Builder(signed).build().verify()
                assertTrue(
                    "expected v2+v3 verified, errors=${result.allErrors} " +
                        "warnings=${result.warnings}",
                    result.isVerifiedUsingV2Scheme && result.isVerifiedUsingV3Scheme
                )
                // If overall verification fails, it must be the accepted
                // v1-only shape (all errors are JAR_SIG_*).
                assertTrue(
                    "unexpected non-v1 errors: ${result.allErrors}",
                    result.isVerified ||
                        result.allErrors.all { it.issue.name.startsWith("JAR_SIG_") }
                )
            } finally {
                DeviceApkSigner.clearImported()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun appRootsUseVendorPackageFromManifestComponentNames() {
        // Lumii-style layout: the manifest package has no classes; all app
        // code lives under a vendor package named by component FQCNs.
        val dir = Files.createTempDirectory("approots-vendor").toFile()
        try {
            val apk = File(dir, "vendor.apk")
            ZipOutputStream(apk.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(
                    minimalBinaryManifest(
                        "com.camerasideas.instashot.activity.PlayerActivity"
                    )
                )
                zip.closeEntry()
            }
            val classTypes = listOf(
                "Lcom/camerasideas/instashot/activity/A;",
                "Lcom/camerasideas/instashot/activity/B;",
                "Lcom/camerasideas/instashot/store/billing/C;"
            ) + List(20) { "Lcom/example/adsdk/X$it;" }
            val roots = ApkAnalyzer.detectAppRoots(apk, classTypes)
            assertEquals(listOf("com/camerasideas"), roots)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun appRootsIncludeManifestPackageWhenLibraryOutcountsIt() {
        // EZ Notes shape: the bundled DynamicBilling vendor package has
        // more classes than the app's own package, and its component
        // names appear in the manifest. Picking roots by class count
        // alone selected only com/pranavpandey, so readable app classes
        // (BillingActivity) were classified as third-party and dropped.
        // The real <manifest package=...> root must always be included.
        val dir = Files.createTempDirectory("approots-eznotes").toFile()
        try {
            val apk = File(dir, "eznotes.apk")
            ZipOutputStream(apk.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(
                    minimalBinaryManifest(
                        "com.pristineusa.android.speechtotext",
                        extraStrings = listOf(
                            "com.pranavpandey.android.dynamic.billing.BillingActivity",
                            "com.pranavpandey.theme"
                        )
                    )
                )
                zip.closeEntry()
            }
            val classTypes = List(30) { i ->
                "Lcom/pranavpandey/android/dynamic/billing/model/X$i;"
            } + List(16) { i ->
                "Lcom/pristineusa/android/speechtotext/ui/X$i;"
            } + listOf(
                "Lcom/pristineusa/android/speechtotext/dynamic/billing/BillingActivity;"
            )
            val roots = ApkAnalyzer.detectAppRoots(apk, classTypes)
            assertTrue(
                "manifest package root missing: $roots",
                roots.contains("com/pristineusa")
            )
            assertTrue(
                "vendor (billing library) root missing: $roots",
                roots.contains("com/pranavpandey")
            )
            assertTrue(
                "BillingActivity not app-own: $roots",
                ApkAnalyzer.isAppOwn(
                    "Lcom/pristineusa/android/speechtotext/dynamic/billing/BillingActivity;",
                    roots
                )
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun appRootsFallbackSkipsAdSdkPackages() {
        // With no usable manifest strings, the dominant-cluster fallback
        // must not pick a large ad-mediation SDK (com/iab) over app code.
        val dir = Files.createTempDirectory("approots-fallback").toFile()
        try {
            val apk = File(dir, "fallback.apk")
            ZipOutputStream(apk.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(byteArrayOf(0, 1, 2, 3))
                zip.closeEntry()
            }
            val classTypes = List(30) { "Lcom/iab/mediate/X$it;" } +
                List(5) { "Lcom/camerasideas/instashot/store/billing/C$it;" }
            val roots = ApkAnalyzer.detectAppRoots(apk, classTypes)
            assertEquals(listOf("com/camerasideas"), roots)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun uiShowPredicatesAreNeverForceTrueGates() {
        // Easy Notes: BaseActivity.showLock() returns
        // isVip() && isLockOn() && appSwitchEnabled. As a "delegate" it was
        // force-true patched, so the lock screen appeared on every launch.
        // Boolean show*/shouldShow*/isShowing*/display* predicates mean
        // "display this UI" — true is the opposite of unlocking.
        assertTrue(ApkAnalyzer.isUiShowPredicateName("showLock"))
        assertTrue(ApkAnalyzer.isUiShowPredicateName("showPaywall"))
        assertTrue(ApkAnalyzer.isUiShowPredicateName("shouldShowAds"))
        assertTrue(ApkAnalyzer.isUiShowPredicateName("canShowLock"))
        assertTrue(ApkAnalyzer.isUiShowPredicateName("isShowingBanner"))
        assertTrue(ApkAnalyzer.isUiShowPredicateName("displayUpgradeDialog"))
        assertTrue(!ApkAnalyzer.isUiShowPredicateName("isVip"))
        assertTrue(!ApkAnalyzer.isUiShowPredicateName("isPremium"))
        assertTrue(!ApkAnalyzer.isUiShowPredicateName("hasUnlockedFeature"))
        assertTrue(!ApkAnalyzer.isUiShowPredicateName("p"))
    }

    @Test
    fun premiumPackageContextCoversObfuscatedClasses() {
        assertTrue(
            ApkAnalyzer.hasPremiumPackageContext("com.example.store.billing.a")
        )
        assertTrue(
            ApkAnalyzer.hasPremiumPackageContext(
                "com.camerasideas.instashot.compose.subscribe.a"
            )
        )
        assertTrue(!ApkAnalyzer.hasPremiumPackageContext("com.example.ui.Player"))
        assertTrue(!ApkAnalyzer.hasPremiumPackageContext("com.example.a.b"))
    }

    @Test
    fun nativeCertCheckAssetsAreTamperRisks() = runBlocking {
        // Lumii-style native pins: assets/check/cer.json checked by
        // libcer.so, plus libpglarmor.so integrity armor.
        val dir = Files.createTempDirectory("native-cert").toFile()
        try {
            val apk = File(dir, "nativecert.apk")
            ZipOutputStream(apk.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("assets/check/cer.json"))
                zip.write("{}".toByteArray(Charsets.UTF_8))
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("assets/check/cer.cer"))
                zip.write(byteArrayOf(1, 2, 3))
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("lib/arm64-v8a/libcer.so"))
                zip.write(byteArrayOf(4, 5, 6))
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("lib/arm64-v8a/libpglarmor.so"))
                zip.write(byteArrayOf(7, 8, 9))
                zip.closeEntry()
            }
            val risks = com.apkpatcher.analyzer.TamperDetector.detect(apk)
            assertTrue(
                "expected SIGNATURE_CHECK risk, got $risks",
                risks.any { it.kind == com.apkpatcher.analyzer.TamperRisk.Kind.SIGNATURE_CHECK }
            )
            assertTrue(
                "expected PACKER risk, got $risks",
                risks.any { it.kind == com.apkpatcher.analyzer.TamperRisk.Kind.PACKER }
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun obfuscatedVipRepositoryGettersAreDetected() = runBlocking {
        // Lumii pattern: a fully obfuscated repository (no package, opaque
        // name) holding entitlement in obfuscated StateFlow-like holders.
        // Its only class-level signal is the "vip_type" prefs key. The
        // derived getter (two holders) and the cached accessor (one holder,
        // Boolean unbox) must both surface as reactive-accessor findings.
        fun holderGetValue(): ImmutableMethodReference =
            ImmutableMethodReference(
                "Lx/y;", "getValue", emptyList(), "Ljava/lang/Object;"
            )

        fun accessorImpl(): MutableMethodImplementation =
            MutableMethodImplementation(2).apply {
                addInstruction(
                    BuilderInstruction22c(
                        DexOpcode.IGET_OBJECT, 1, 0,
                        ImmutableFieldReference("Lrq9;", "e", "Lx/y;")
                    )
                )
                addInstruction(
                    BuilderInstruction35c(
                        DexOpcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, holderGetValue()
                    )
                )
                addInstruction(BuilderInstruction11x(DexOpcode.MOVE_RESULT_OBJECT, 1))
                addInstruction(
                    BuilderInstruction21c(
                        DexOpcode.CHECK_CAST, 1,
                        ImmutableTypeReference("Ljava/lang/Boolean;")
                    )
                )
                addInstruction(
                    BuilderInstruction35c(
                        DexOpcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0,
                        ImmutableMethodReference(
                            "Ljava/lang/Boolean;", "booleanValue", emptyList(), "Z"
                        )
                    )
                )
                addInstruction(BuilderInstruction11x(DexOpcode.MOVE_RESULT, 1))
                addInstruction(BuilderInstruction11x(DexOpcode.RETURN, 1))
            }

        fun derivedImpl(): MutableMethodImplementation =
            MutableMethodImplementation(3).apply {
                // vipType holder -> intValue (unused result is fine here)
                addInstruction(
                    BuilderInstruction22c(
                        DexOpcode.IGET_OBJECT, 1, 0,
                        ImmutableFieldReference("Lrq9;", "f", "Lx/y;")
                    )
                )
                addInstruction(
                    BuilderInstruction35c(
                        DexOpcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, holderGetValue()
                    )
                )
                addInstruction(BuilderInstruction11x(DexOpcode.MOVE_RESULT_OBJECT, 1))
                addInstruction(
                    BuilderInstruction21c(
                        DexOpcode.CHECK_CAST, 1,
                        ImmutableTypeReference("Ljava/lang/Number;")
                    )
                )
                addInstruction(
                    BuilderInstruction35c(
                        DexOpcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0,
                        ImmutableMethodReference(
                            "Ljava/lang/Number;", "intValue", emptyList(), "I"
                        )
                    )
                )
                addInstruction(BuilderInstruction11x(DexOpcode.MOVE_RESULT, 1))
                // isTempPro holder -> booleanValue, returned
                addInstruction(
                    BuilderInstruction22c(
                        DexOpcode.IGET_OBJECT, 2, 0,
                        ImmutableFieldReference("Lrq9;", "e", "Lx/y;")
                    )
                )
                addInstruction(
                    BuilderInstruction35c(
                        DexOpcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, holderGetValue()
                    )
                )
                addInstruction(BuilderInstruction11x(DexOpcode.MOVE_RESULT_OBJECT, 2))
                addInstruction(
                    BuilderInstruction21c(
                        DexOpcode.CHECK_CAST, 2,
                        ImmutableTypeReference("Ljava/lang/Boolean;")
                    )
                )
                addInstruction(
                    BuilderInstruction35c(
                        DexOpcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0,
                        ImmutableMethodReference(
                            "Ljava/lang/Boolean;", "booleanValue", emptyList(), "Z"
                        )
                    )
                )
                addInstruction(BuilderInstruction11x(DexOpcode.MOVE_RESULT, 2))
                addInstruction(BuilderInstruction11x(DexOpcode.RETURN, 2))
            }

        fun boolMethod(name: String, impl: MutableMethodImplementation) = ImmutableMethod(
            "Lrq9;", name, emptyList(), "Z", 0x1, emptySet(), emptySet(), impl
        )

        val loadImpl = MutableMethodImplementation(2).apply {
            addInstruction(
                BuilderInstruction21c(
                    DexOpcode.CONST_STRING, 1,
                    ImmutableStringReference("vip_type")
                )
            )
            addInstruction(BuilderInstruction10x(DexOpcode.RETURN_VOID))
        }
        val repo = ImmutableClassDef(
            "Lrq9;", 0x1, "Ljava/lang/Object;", emptyList(), null, emptySet(),
            emptyList(),
            listOf(
                boolMethod("c", accessorImpl()),
                boolMethod("b", derivedImpl()),
                ImmutableMethod(
                    "Lrq9;", "load", emptyList(), "V", 0x1,
                    emptySet(), emptySet(), loadImpl
                )
            )
        )

        fun callerMethod(name: String, target: String): ImmutableMethod {
            val impl = MutableMethodImplementation(1).apply {
                repeat(2) {
                    addInstruction(
                        BuilderInstruction35c(
                            DexOpcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0,
                            ImmutableMethodReference(
                                "Lrq9;", target, emptyList(), "Z"
                            )
                        )
                    )
                    addInstruction(BuilderInstruction11x(DexOpcode.MOVE_RESULT, 0))
                }
                addInstruction(BuilderInstruction10x(DexOpcode.RETURN_VOID))
            }
            return ImmutableMethod(
                "Ltest/app/Caller;", name, emptyList(), "V", 0x1,
                emptySet(), emptySet(), impl
            )
        }
        val caller = ImmutableClassDef(
            "Ltest/app/Caller;", 0x1, "Ljava/lang/Object;", emptyList(), null,
            emptySet(), emptyList(),
            listOf(callerMethod("checkA", "c"), callerMethod("checkB", "b"))
        )

        val dir = Files.createTempDirectory("vip-repo").toFile()
        try {
            val apk = File(dir, "viprepo.apk")
            writeZipApk(apk, dexBytes(listOf(repo, caller)))
            // Default scan (third-party off): the root-package repository
            // class must still count as app-owned via the obfuscated-name
            // rule, or its findings are filtered out entirely.
            assertTrue(
                ApkAnalyzer.isAppOwn("Lrq9;", listOf("test/app"))
            )
            assertTrue(
                ApkAnalyzer.isAppOwn("Lfla;", listOf("com/camerasideas"))
            )
            val results = ArrayList<AnalysisResult>()
            ApkAnalyzer.scan(apk, includeThirdParty = false) { results.add(it) }
            val bySig = results.associateBy { it.methodSignature }
            val accessor = bySig["Lrq9;->c()Z"]
            assertNotNull("accessor finding missing: ${bySig.keys}", accessor)
            assertTrue("accessor must be reactive", accessor!!.reactiveAccessor)
            val derived = bySig["Lrq9;->b()Z"]
            assertNotNull("derived finding missing: ${bySig.keys}", derived)
            assertTrue("derived must be reactive", derived!!.reactiveAccessor)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun letterboxdStyleGatesAreDetected() = runBlocking {
        // Letterboxd pattern: entitlement lives in model-class boxed
        // getters (getCan*/getHideAds/getHas* reading server fields), a
        // Capabilities.get(enum) contains-check, and showAds helpers that
        // must be forced false. None use strong premium names/context.
        fun boxedGetter(classType: String, name: String, field: String) = ImmutableMethod(
            classType, name, emptyList(), "Ljava/lang/Boolean;", 0x1,
            emptySet(), emptySet(),
            MutableMethodImplementation(2).apply {
                addInstruction(
                    BuilderInstruction22c(
                        DexOpcode.IGET_OBJECT, 1, 0,
                        ImmutableFieldReference(classType, field, "Ljava/lang/Boolean;")
                    )
                )
                addInstruction(BuilderInstruction11x(DexOpcode.RETURN_OBJECT, 1))
            }
        )

        val model = ImmutableClassDef(
            "Ltest/app/model/MemberAccount;", 0x1, "Ljava/lang/Object;",
            emptyList(), null, emptySet(), emptyList(),
            listOf(
                boxedGetter(
                    "Ltest/app/model/MemberAccount;", "getCanComment", "canComment"
                ),
                boxedGetter(
                    "Ltest/app/model/MemberAccount;", "getHideAds", "hideAds"
                ),
                boxedGetter(
                    "Ltest/app/model/MemberAccount;",
                    "getHasActiveSubscription", "hasActiveSubscription"
                )
            )
        )

        val capabilities = ImmutableClassDef(
            "Ltest/app/services/Capabilities;", 0x1, "Ljava/lang/Object;",
            emptyList(), null, emptySet(), emptyList(),
            listOf(
                ImmutableMethod(
                    "Ltest/app/services/Capabilities;", "get",
                    listOf(
                        ImmutableMethodParameter(
                            "Ltest/app/services/Cap;",
                            emptySet<org.jf.dexlib2.iface.Annotation>(),
                            null
                        )
                    ),
                    "Z", 0x1,
                    emptySet(), emptySet(),
                    MutableMethodImplementation(3).apply {
                        addInstruction(
                            BuilderInstruction22c(
                                DexOpcode.IGET_OBJECT, 2, 0,
                                ImmutableFieldReference(
                                    "Ltest/app/services/Capabilities;",
                                    "caps", "Ljava/util/List;"
                                )
                            )
                        )
                        addInstruction(
                            BuilderInstruction35c(
                                DexOpcode.INVOKE_VIRTUAL, 2, 2, 1, 0, 0, 0,
                                ImmutableMethodReference(
                                    "Ljava/util/List;", "contains",
                                    listOf("Ljava/lang/Object;"), "Z"
                                )
                            )
                        )
                        addInstruction(BuilderInstruction11x(DexOpcode.MOVE_RESULT, 2))
                        addInstruction(BuilderInstruction11x(DexOpcode.RETURN, 2))
                    }
                )
            )
        )

        val adHelper = ImmutableClassDef(
            "Ltest/app/helper/AdmobHelper;", 0x1, "Ljava/lang/Object;",
            emptyList(), null, emptySet(), emptyList(),
            listOf(
                ImmutableMethod(
                    "Ltest/app/helper/AdmobHelper;", "showAds",
                    emptyList(), "Z", 0x1, emptySet(), emptySet(),
                    MutableMethodImplementation(1).apply {
                        addInstruction(BuilderInstruction11n(DexOpcode.CONST_4, 0, 0))
                        addInstruction(BuilderInstruction11x(DexOpcode.RETURN, 0))
                    }
                )
            )
        )

        fun callerInvoke(
            defining: String, name: String, ret: String,
            params: List<String>, boxed: Boolean
        ) = BuilderInstruction35c(
            DexOpcode.INVOKE_VIRTUAL,
            if (params.isEmpty()) 1 else 2,
            0, 0, 0, 0, 0,
            ImmutableMethodReference(defining, name, params, ret)
        ).let { invoke ->
            val isBoxed = boxed
            listOf(
                invoke,
                BuilderInstruction11x(
                    if (isBoxed) DexOpcode.MOVE_RESULT_OBJECT else DexOpcode.MOVE_RESULT, 0
                )
            )
        }

        fun callerMethod(
            name: String,
            calls: List<Triple<String, String, List<String>>>,
            boxed: Boolean
        ): ImmutableMethod {
            val impl = MutableMethodImplementation(1)
            calls.forEach { (defining, target, params) ->
                repeat(2) {
                    val parts = callerInvoke(
                        defining, target,
                        if (boxed) "Ljava/lang/Boolean;" else "Z",
                        params, boxed
                    )
                    parts.forEach { impl.addInstruction(it) }
                }
            }
            impl.addInstruction(BuilderInstruction10x(DexOpcode.RETURN_VOID))
            return ImmutableMethod(
                "Ltest/app/Caller;", name, emptyList(), "V", 0x1,
                emptySet(), emptySet(), impl
            )
        }

        val caller = ImmutableClassDef(
            "Ltest/app/Caller;", 0x1, "Ljava/lang/Object;", emptyList(), null,
            emptySet(), emptyList(),
            listOf(
                callerMethod(
                    "checkModel",
                    listOf(
                        Triple(
                            "Ltest/app/model/MemberAccount;",
                            "getCanComment", emptyList<String>()
                        ),
                        Triple(
                            "Ltest/app/model/MemberAccount;",
                            "getHideAds", emptyList<String>()
                        ),
                        Triple(
                            "Ltest/app/model/MemberAccount;",
                            "getHasActiveSubscription", emptyList<String>()
                        )
                    ),
                    boxed = true
                ),
                callerMethod(
                    "checkCaps",
                    listOf(
                        Triple(
                            "Ltest/app/services/Capabilities;", "get",
                            listOf("Ltest/app/services/Cap;")
                        )
                    ),
                    boxed = false
                ),
                callerMethod(
                    "checkAds",
                    listOf(
                        Triple("Ltest/app/helper/AdmobHelper;", "showAds", emptyList<String>())
                    ),
                    boxed = false
                )
            )
        )

        val dir = Files.createTempDirectory("letterboxd-gates").toFile()
        try {
            val apk = File(dir, "letterboxd.apk")
            writeZipApk(apk, dexBytes(listOf(model, capabilities, adHelper, caller)))
            val results = ArrayList<AnalysisResult>()
            ApkAnalyzer.scan(apk, includeThirdParty = false) { results.add(it) }
            val bySig = results.associateBy { it.methodSignature }
            val canComment = bySig["Ltest/app/model/MemberAccount;->getCanComment()Ljava/lang/Boolean;"]
            assertNotNull("getCanComment missing: ${bySig.keys}", canComment)
            assertTrue("getCanComment must be patchable", canComment!!.patchable)
            val hideAds = bySig["Ltest/app/model/MemberAccount;->getHideAds()Ljava/lang/Boolean;"]
            assertNotNull("getHideAds missing: ${bySig.keys}", hideAds)
            val caps = bySig["Ltest/app/services/Capabilities;->get(Ltest/app/services/Cap;)Z"]
            assertNotNull("Capabilities.get missing: ${bySig.keys}", caps)
            assertEquals(AnalysisResult.Type.BILLING_GATE, caps!!.type)
            val showAds = bySig["Ltest/app/helper/AdmobHelper;->showAds()Z"]
            assertNotNull("showAds missing: ${bySig.keys}", showAds)
            assertTrue("showAds must be adShowGate", showAds!!.adShowGate)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun sealedTierGetterIsSpoofedToPatronSingleton() = runBlocking {
        // Letterboxd pattern: tier is a sealed class (MemberStatus with a
        // Patron object subclass), not a Java enum. The getter must be
        // detected and rewritten to return MemberStatus$Patron.INSTANCE.
        val patronClass = ImmutableClassDef(
            "Ltest/app/model/MemberStatus\$Patron;", 0x11, "Ltest/app/model/MemberStatus;",
            emptyList(), null, emptySet(),
            listOf(
                org.jf.dexlib2.immutable.ImmutableField(
                    "Ltest/app/model/MemberStatus\$Patron;", "INSTANCE",
                    "Ltest/app/model/MemberStatus\$Patron;", 0x19,
                    null, com.google.common.collect.ImmutableSet.of(), null
                )
            ),
            emptyList()
        )
        val memberClass = ImmutableClassDef(
            "Ltest/app/model/Member;", 0x1, "Ljava/lang/Object;",
            emptyList(), null, emptySet(), emptyList(),
            listOf(
                ImmutableMethod(
                    "Ltest/app/model/Member;", "getMemberStatus", emptyList(),
                    "Ltest/app/model/MemberStatus;", 0x1, emptySet(), emptySet(),
                    MutableMethodImplementation(2).apply {
                        addInstruction(
                            BuilderInstruction22c(
                                DexOpcode.IGET_OBJECT, 1, 0,
                                ImmutableFieldReference(
                                    "Ltest/app/model/Member;",
                                    "memberStatus", "Ltest/app/model/MemberStatus;"
                                )
                            )
                        )
                        addInstruction(BuilderInstruction11x(DexOpcode.RETURN_OBJECT, 1))
                    }
                )
            )
        )
        val callerImpl = MutableMethodImplementation(1).apply {
            repeat(2) {
                addInstruction(
                    BuilderInstruction35c(
                        DexOpcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0,
                        ImmutableMethodReference(
                            "Ltest/app/model/Member;", "getMemberStatus",
                            emptyList(), "Ltest/app/model/MemberStatus;"
                        )
                    )
                )
                addInstruction(BuilderInstruction11x(DexOpcode.MOVE_RESULT_OBJECT, 0))
            }
            addInstruction(BuilderInstruction10x(DexOpcode.RETURN_VOID))
        }
        val caller = ImmutableClassDef(
            "Ltest/app/Caller;", 0x1, "Ljava/lang/Object;", emptyList(), null,
            emptySet(), emptyList(),
            listOf(
                ImmutableMethod(
                    "Ltest/app/Caller;", "checkStatus", emptyList(), "V", 0x1,
                    emptySet(), emptySet(), callerImpl
                )
            )
        )

        val dir = Files.createTempDirectory("sealed-tier").toFile()
        try {
            val apk = File(dir, "sealed.apk")
            writeZipApk(apk, dexBytes(listOf(patronClass, memberClass, caller)))
            val results = ArrayList<AnalysisResult>()
            ApkAnalyzer.scan(apk, includeThirdParty = false) { results.add(it) }
            val finding = results.firstOrNull {
                it.methodSignature == "Ltest/app/model/Member;->getMemberStatus()Ltest/app/model/MemberStatus;"
            }
            assertNotNull("sealed-tier finding missing: ${results.map { it.methodSignature }}", finding)
            assertEquals("Patron", finding!!.enumConstant)
            assertEquals(
                "Ltest/app/model/MemberStatus\$Patron;",
                finding.enumDeclaringClass
            )
            assertEquals("INSTANCE", finding.enumFieldName)
            assertTrue("sealed-tier finding must be patchable", finding.patchable)

            val context = org.robolectric.RuntimeEnvironment.getApplication()
            val p12 = javaClass.getResourceAsStream("/test-signing.pkcs12")!!.readBytes()
            DeviceApkSigner.importPkcs12(p12, "testpass")
            try {
                val out = File(dir, "sealed-patched.apk")
                ApkPatcher.patch(context, apk, out, listOf(finding), null, null) { }
                assertTrue("patched apk missing", out.isFile)
                val dexBytes = ZipFile(out).use { zip ->
                    val entry = zip.getEntry("classes.dex") ?: zip.getEntry("classes2.dex")!!
                    zip.getInputStream(entry).use { it.readBytes() }
                }
                val dexFile = File(dir, "patched.dex").apply { writeBytes(dexBytes) }
                val dex = org.jf.dexlib2.DexFileFactory.loadDexFile(
                    dexFile, org.jf.dexlib2.Opcodes.getDefault()
                )
                val getter = dex.classes
                    .first { it.type == "Ltest/app/model/Member;" }
                    .methods.first { it.name == "getMemberStatus" }
                val hasPatronSget = getter.implementation!!.instructions.any { ins ->
                    ins.opcode == DexOpcode.SGET_OBJECT &&
                        ((ins as? org.jf.dexlib2.iface.instruction.ReferenceInstruction)
                            ?.reference as? org.jf.dexlib2.iface.reference.FieldReference)
                            ?.let {
                                it.definingClass == "Ltest/app/model/MemberStatus\$Patron;" &&
                                    it.name == "INSTANCE"
                            } == true
                }
                assertTrue("patched getter must sget Patron.INSTANCE", hasPatronSget)
            } finally {
                DeviceApkSigner.clearImported()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    // ------------------------------------------------------------------
    // Synthetic APK construction (dex via dexlib2, manifest hand-built)
    // ------------------------------------------------------------------

    private fun gateClass(classType: String) = ImmutableClassDef(
        classType, 0x1, "Ljava/lang/Object;", emptyList(), null, emptySet(),
        emptyList(), listOf(boolGateMethod(classType, "isPremium"))
    )

    private fun callerClass() = ImmutableClassDef(
        "Ltest/app/Caller;", 0x1, "Ljava/lang/Object;", emptyList(), null, emptySet(),
        emptyList(),
        listOf(
            ImmutableMethod(
                "Ltest/app/Caller;", "checkPremium", emptyList(), "Z", 0x9,
                emptySet(), emptySet(),
                MutableMethodImplementation(1).apply {
                    addInstruction(
                        BuilderInstruction35c(
                            DexOpcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                            ImmutableMethodReference(
                                "Ltest/sdk/SdkGate;", "isPremium", emptyList(), "Z"
                            )
                        )
                    )
                    addInstruction(BuilderInstruction11x(DexOpcode.MOVE_RESULT, 0))
                    addInstruction(BuilderInstruction11x(DexOpcode.RETURN, 0))
                }
            )
        )
    )

    private fun dexBytes(classes: List<ImmutableClassDef>): ByteArray {
        val tmp = File.createTempFile("synthetic", ".dex")
        try {
            val pool = DexPool(Opcodes.getDefault())
            classes.forEach { pool.internClass(it) }
            val store = org.jf.dexlib2.writer.io.FileDataStore(tmp)
            try {
                pool.writeTo(store)
            } finally {
                store.close()
            }
            return tmp.readBytes()
        } finally {
            tmp.delete()
        }
    }

    private fun writeZipApk(file: File, dex: ByteArray) {
        ZipOutputStream(file.outputStream()).use { zip ->
            zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zip.write(minimalBinaryManifest("test.app")); zip.closeEntry()
            zip.putNextEntry(ZipEntry("classes.dex"))
            zip.write(dex); zip.closeEntry()
        }
    }

    /** Minimal HBC v99 bundle (12-byte function headers, no overflow). */
    private fun buildHbc99(strings: List<String>, funcBytecode: List<ByteArray>): ByteArray {
        val storage = ByteArrayOutputStream()
        val small = ArrayList<Int>()
        for (s in strings) {
            val data = s.toByteArray(Charsets.UTF_8)
            small.add((storage.size() shl 1) or (data.size shl 24))
            storage.write(data)
        }
        val funcCount = funcBytecode.size
        val kindsOff = 128 + funcCount * 12
        val hashesOff = kindsOff + 4
        val smallOff = hashesOff + 4
        val overflowOff = smallOff + strings.size * 4
        val storageOff = overflowOff
        val bytecodeBase = storageOff + storage.size()
        val totalLen = bytecodeBase + funcBytecode.sumOf { it.size } + 20

        fun putU32(buf: ByteArray, off: Int, v: Int) {
            buf[off] = (v and 0xFF).toByte()
            buf[off + 1] = ((v ushr 8) and 0xFF).toByte()
            buf[off + 2] = ((v ushr 16) and 0xFF).toByte()
            buf[off + 3] = ((v ushr 24) and 0xFF).toByte()
        }
        fun putU64(buf: ByteArray, off: Int, v: Long) {
            putU32(buf, off, v.toInt()); putU32(buf, off + 4, (v ushr 32).toInt())
        }
        fun u32le(v: Int): ByteArray = byteArrayOf(
            (v and 0xFF).toByte(), ((v ushr 8) and 0xFF).toByte(),
            ((v ushr 16) and 0xFF).toByte(), ((v ushr 24) and 0xFF).toByte()
        )

        val header = ByteArray(128)
        putU64(header, 0, com.apkpatcher.analyzer.HermesBytecode.MAGIC)
        putU32(header, 8, 99)
        putU32(header, 32, totalLen)
        putU32(header, 36, 0)
        putU32(header, 40, funcCount)
        putU32(header, 44, 1)
        putU32(header, 48, 1)
        putU32(header, 52, strings.size)
        putU32(header, 56, 0)
        putU32(header, 60, storage.size())

        val out = ByteArrayOutputStream()
        out.write(header)
        var offset = bytecodeBase
        for ((i, blob) in funcBytecode.withIndex()) {
            val word1 = offset and 0x1FFFFFF
            val word2 = (blob.size and 0x7FFF) or ((i and 0x1FFFF) shl 15)
            out.write(u32le(word1))
            out.write(u32le(word2))
            out.write(u32le(0))
            offset += blob.size
        }
        out.write(u32le(1)) // one string kind, count 1, not identifier
        out.write(ByteArray(4)) // identifier hashes
        for (value in small) out.write(u32le(value))
        out.write(storage.toByteArray())
        for (blob in funcBytecode) out.write(blob)
        out.write(ByteArray(20))
        val bytes = out.toByteArray()
        assertEquals(totalLen, bytes.size)
        return bytes
    }

    private fun boolGateMethod(classType: String, name: String) =
        ImmutableMethod(
            classType, name, emptyList(), "Z", 0x9,
            emptySet(), emptySet(),
            MutableMethodImplementation(1).apply {
                addInstruction(BuilderInstruction11n(DexOpcode.CONST_4, 0, 0))
                addInstruction(BuilderInstruction11x(DexOpcode.RETURN, 0))
            }
        )

    private fun writeSyntheticApk(apk: File) {
        val dexFile = File(apk.parentFile, "classes.dex.tmp")
        val pool = DexPool(Opcodes.getDefault())
        pool.internClass(
            ImmutableClassDef(
                "Ltest/app/AppGate;", 0x1, "Ljava/lang/Object;", emptyList(), null, emptySet(),
                emptyList(), listOf(boolGateMethod("Ltest/app/AppGate;", "isPremium"))
            )
        )
        pool.internClass(
            ImmutableClassDef(
                "Ltest/sdk/SdkGate;", 0x1, "Ljava/lang/Object;", emptyList(), null, emptySet(),
                emptyList(), listOf(boolGateMethod("Ltest/sdk/SdkGate;", "isPremium"))
            )
        )
        val callerImpl = MutableMethodImplementation(1).apply {
            addInstruction(
                BuilderInstruction35c(
                    DexOpcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                    ImmutableMethodReference("Ltest/sdk/SdkGate;", "isPremium", emptyList(), "Z")
                )
            )
            addInstruction(BuilderInstruction11x(DexOpcode.MOVE_RESULT, 0))
            addInstruction(BuilderInstruction11x(DexOpcode.RETURN, 0))
        }
        pool.internClass(
            ImmutableClassDef(
                "Ltest/app/Caller;", 0x1, "Ljava/lang/Object;", emptyList(), null, emptySet(),
                emptyList(),
                listOf(
                    ImmutableMethod(
                        "Ltest/app/Caller;", "checkPremium", emptyList(), "Z", 0x9,
                        emptySet(), emptySet(), callerImpl
                    )
                )
            )
        )
        val store = org.jf.dexlib2.writer.io.FileDataStore(dexFile)
        try {
            pool.writeTo(store)
        } finally {
            store.close()
        }
        ZipOutputStream(apk.outputStream()).use { zip ->
            zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zip.write(minimalBinaryManifest("test.app"))
            zip.closeEntry()
            zip.putNextEntry(ZipEntry("classes.dex"))
            zip.write(dexFile.readBytes())
            zip.closeEntry()
        }
        dexFile.delete()
    }

    /** Minimal valid binary AndroidManifest (UTF-16 string pool). */
    private fun minimalBinaryManifest(
        packageName: String,
        minSdkVersion: Int = 26,
        extraStrings: List<String> = emptyList()
    ): ByteArray {
        // Extra strings are appended after the fixed indices above so the
        // hardcoded name/resource indices below stay valid.
        val strings = listOf(
            "android",
            "http://schemas.android.com/apk/res/android",
            "manifest",
            "package",
            packageName,
            "uses-sdk",
            "minSdkVersion",
            "targetSdkVersion",
            "versionCode",
            "versionName",
            "1.0"
        ) + extraStrings
        fun u16(out: ByteArrayOutputStream, v: Int) {
            out.write(v and 0xFF); out.write((v ushr 8) and 0xFF)
        }
        fun u32(out: ByteArrayOutputStream, v: Int) {
            u16(out, v and 0xFFFF); u16(out, (v ushr 16) and 0xFFFF)
        }

        // String pool body (UTF-16LE, padded to 4-byte alignment).
        val encoded = strings.map { s ->
            val b = ByteArrayOutputStream()
            u16(b, s.length)
            for (ch in s) u16(b, ch.code)
            u16(b, 0)
            b.toByteArray()
        }
        val offsets = IntArray(strings.size)
        var cursor = 0
        val poolData = ByteArrayOutputStream()
        encoded.forEachIndexed { index, bytes ->
            offsets[index] = cursor
            poolData.write(bytes)
            val pad = (4 - (cursor + bytes.size) % 4) % 4
            repeat(pad) { poolData.write(0) }
            cursor += bytes.size + pad
        }
        val poolBody = poolData.toByteArray()
        val stringsStart = 28 + 4 * strings.size

        val pool = ByteArrayOutputStream()
        u16(pool, 0x0001); u16(pool, 28); u32(pool, stringsStart + poolBody.size)
        u32(pool, strings.size); u32(pool, 0); u32(pool, 0)
        u32(pool, stringsStart); u32(pool, 0)
        for (off in offsets) u32(pool, off)
        pool.write(poolBody)

        fun node(type: Int, size: Int): ByteArrayOutputStream {
            val b = ByteArrayOutputStream()
            u16(b, type); u16(b, 16); u32(b, size)
            u32(b, 0); u32(b, 0xFFFFFFFF.toInt())
            return b
        }
        fun startElement(nameIndex: Int, attrs: List<IntArray>): ByteArray {
            val size = 16 + 20 + 20 * attrs.size
            val b = node(0x0102, size)
            u32(b, 0xFFFFFFFF.toInt()); u32(b, nameIndex)
            u16(b, 20); u16(b, 20); u16(b, attrs.size)
            u16(b, 0); u16(b, 0); u16(b, 0)
            for (attr in attrs) {
                u32(b, attr[0]); u32(b, attr[1]); u32(b, attr[2])
                u16(b, 8); b.write(0); b.write(attr[3]); u32(b, attr[4])
            }
            return b.toByteArray()
        }
        fun endElement(nameIndex: Int): ByteArray {
            val b = node(0x0103, 24)
            u32(b, 0xFFFFFFFF.toInt()); u32(b, nameIndex)
            return b.toByteArray()
        }

        val body = ByteArrayOutputStream()
        body.write(pool.toByteArray())
        // Resource map chunk: apksig identifies attributes (minSdkVersion
        // etc.) by resource ID, so map the well-known android attrs.
        val resourceIds = intArrayOf(
            0, 0, 0, 0, 0, 0,
            0x0101020c, // minSdkVersion (string idx 6)
            0x01010270, // targetSdkVersion (7)
            0x0101021b, // versionCode (8)
            0x0101021c  // versionName (9)
        )
        val mapOut = ByteArrayOutputStream()
        u16(mapOut, 0x0180); u16(mapOut, 8); u32(mapOut, 8 + 4 * resourceIds.size)
        for (id in resourceIds) u32(mapOut, id)
        body.write(mapOut.toByteArray())
        // startNamespace prefix=0 uri=1
        val ns = node(0x0100, 24); u32(ns, 0); u32(ns, 1)
        body.write(ns.toByteArray())
        // <manifest package="test.app" android:versionCode="1" android:versionName="1.0">
        body.write(
            startElement(
                2,
                listOf(
                    intArrayOf(-1, 3, 4, 3, 4),
                    intArrayOf(1, 8, -1, 0x10, 1),
                    intArrayOf(1, 9, 10, 3, 10)
                )
            )
        )
        // <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="35">
        body.write(
            startElement(
                5,
                listOf(
                    intArrayOf(1, 6, -1, 0x10, minSdkVersion),
                    intArrayOf(1, 7, -1, 0x10, 35)
                )
            )
        )
        body.write(endElement(5))
        body.write(endElement(2))
        // endNamespace
        val nsEnd = node(0x0101, 24); u32(nsEnd, 0); u32(nsEnd, 1)
        body.write(nsEnd.toByteArray())

        val out = ByteArrayOutputStream()
        u16(out, 0x0003); u16(out, 8); u32(out, 8 + body.size())
        out.write(body.toByteArray())
        return out.toByteArray()
    }

}
