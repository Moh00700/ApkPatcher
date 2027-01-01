package com.apkpatcher.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ApkMergerTest {

    private fun writeZip(dir: File, name: String, entries: Map<String, ByteArray>): File {
        val file = File(dir, name)
        ZipOutputStream(file.outputStream()).use { zip ->
            entries.forEach { (path, bytes) ->
                zip.putNextEntry(ZipEntry(path))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        return file
    }

    private fun b(text: String) = text.toByteArray(Charsets.UTF_8)

    @Test
    fun planMergesDexLibsAndAssetsWithBaseWinning() {
        val dir = Files.createTempDirectory("merge-plan").toFile()
        try {
            val base = writeZip(
                dir, "base.apk",
                linkedMapOf(
                    "AndroidManifest.xml" to b("manifest"),
                    "resources.arsc" to b("base-arsc"),
                    "classes.dex" to b("base-dex1"),
                    "classes2.dex" to b("base-dex2"),
                    "lib/arm64-v8a/liba.so" to b("liba"),
                    "res/raw/shared.bin" to b("base-shared"),
                    "META-INF/MANIFEST.MF" to b("sig"),
                    "META-INF/CERT.SF" to b("sig")
                )
            )
            val splitDex = writeZip(
                dir, "split_config.arm64_v8a.apk",
                linkedMapOf(
                    "AndroidManifest.xml" to b("split-manifest"),
                    "resources.arsc" to b("split-arsc"),
                    "classes.dex" to b("split-dex"),
                    "lib/arm64-v8a/libb.so" to b("libb"),
                    "res/raw/shared.bin" to b("split-shared"),
                    "assets/data.txt" to b("asset")
                )
            )
            val splitRes = writeZip(
                dir, "split_config.en.apk",
                linkedMapOf(
                    "res/drawable/icon.png" to b("icon")
                )
            )

            val plan = ApkMerger.plan(base, listOf(splitDex, splitRes))
            val names = plan.entries.map { it.outputName }

            // Base dexes kept as-is; split dex renumbered to classes3.dex.
            assertTrue(names.contains("classes.dex"))
            assertTrue(names.contains("classes2.dex"))
            assertTrue(names.contains("classes3.dex"))
            // Split lib + assets + res carried over.
            assertTrue(names.contains("lib/arm64-v8a/libb.so"))
            assertTrue(names.contains("assets/data.txt"))
            assertTrue(names.contains("res/drawable/icon.png"))
            // Base manifest/arsc authoritative; split copies skipped.
            assertEquals(1, names.count { it == "AndroidManifest.xml" })
            assertEquals(1, names.count { it == "resources.arsc" })
            assertTrue(plan.skippedSplitInternals >= 2)
            // Signature files dropped.
            assertTrue(names.none { it.startsWith("META-INF/") })
            // Conflict: base shared.bin wins.
            assertEquals(
                "res/raw/shared.bin",
                plan.entries.first { it.outputName == "res/raw/shared.bin" }.sourceEntry
            )
            assertTrue(plan.skippedConflicts.contains("res/raw/shared.bin"))
            val shared = plan.entries.first { it.outputName == "res/raw/shared.bin" }
            assertEquals(0, shared.sourceIndex)
            // Counts.
            assertEquals(3, plan.dexCount)
            assertEquals(1, plan.splitDexCount)
            val renumbered = plan.entries.first { it.outputName == "classes3.dex" }
            assertEquals("classes.dex", renumbered.sourceEntry)
            assertEquals(1, renumbered.sourceIndex)
            assertTrue(renumbered.dexRenumbered)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun planWithNoSplitsKeepsBaseEntries() {
        val dir = Files.createTempDirectory("merge-plan-single").toFile()
        try {
            val base = writeZip(
                dir, "base.apk",
                linkedMapOf(
                    "AndroidManifest.xml" to b("m"),
                    "classes.dex" to b("d")
                )
            )
            val plan = ApkMerger.plan(base, emptyList())
            assertEquals(listOf("AndroidManifest.xml", "classes.dex"), plan.entries.map { it.outputName })
            assertEquals(1, plan.dexCount)
            assertEquals(0, plan.splitDexCount)
        } finally {
            dir.deleteRecursively()
        }
    }
}
