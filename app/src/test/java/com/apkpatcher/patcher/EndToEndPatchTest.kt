package com.apkpatcher.patcher

import android.app.Application
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.ApkAnalyzer
import com.apkpatcher.util.ApkContainer
import kotlinx.coroutines.runBlocking
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.builder.MutableMethodImplementation
import org.jf.dexlib2.builder.instruction.BuilderInstruction11n
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c
import org.jf.dexlib2.iface.Method
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction
import org.jf.dexlib2.immutable.ImmutableClassDef
import org.jf.dexlib2.immutable.ImmutableMethod
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference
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

            val plans = ApkPatcher.plan(context, bundle.base, results)
            val appPlan = plans.firstOrNull { it.signature == appGate.methodSignature }
            val sdkPlan = plans.firstOrNull { it.signature == sdkGate.methodSignature }
            assertNotNull("no plan for AppGate: $plans", appPlan)
            assertTrue(appPlan!!.applicable)
            assertNotNull("no plan for SdkGate: $plans", sdkPlan)
            assertTrue(sdkPlan!!.applicable)
            assertEquals(ApkPatcher.Strategy.CALLER_SIDE_TRUE, sdkPlan.strategy)

            val p12 = javaClass.getResourceAsStream("/test-signing.p12")!!.readBytes()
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

    // ------------------------------------------------------------------
    // Synthetic APK construction (dex via dexlib2, manifest hand-built)
    // ------------------------------------------------------------------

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
    private fun minimalBinaryManifest(packageName: String): ByteArray {
        val strings = listOf(
            "android",
            "http://schemas.android.com/apk/res/android",
            "manifest",
            "package",
            packageName,
            "uses-sdk",
            "minSdkVersion"
        )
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
        // startNamespace prefix=0 uri=1
        val ns = node(0x0100, 24); u32(ns, 0); u32(ns, 1)
        body.write(ns.toByteArray())
        // <manifest package="test.app">
        body.write(startElement(2, listOf(intArrayOf(-1, 3, 4, 3, 4))))
        // <uses-sdk android:minSdkVersion="26">
        body.write(startElement(5, listOf(intArrayOf(1, 6, -1, 0x10, 26))))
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
