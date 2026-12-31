package com.apkpatcher.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Hostile-bundle tests for [ApkContainer]: traversal names, duplicates,
 * entry-count floods and compression bombs must never write outside the
 * bundle work directory or exceed the extraction limits.
 */
class ApkContainerSecurityTest {

    @get:Rule val temp = TemporaryFolder()

    @Test fun backslashTraversalIsFlattenedInsideWorkDir() {
        val archive = File(temp.root, "backslash.apks")
        writeBundle(archive, listOf("..\\..\\outside\\base.apk" to apkBytes("base")))

        val bundle = ApkContainer.open(archive, temp.root)

        assertEquals(temp.root, bundle.workDir.parentFile)
        assertEquals(bundle.workDir.canonicalFile, bundle.base.canonicalFile.parentFile)
        assertFalse(File(temp.root, "outside").exists())
    }

    @Test fun absoluteEntryPathIsFlattenedInsideWorkDir() {
        val archive = File(temp.root, "absolute.apks")
        val target = File(temp.root, "abs_evil.apk")
        writeBundle(archive, listOf("${target.absolutePath}" to apkBytes("base")))

        val bundle = ApkContainer.open(archive, temp.root)

        assertEquals(bundle.workDir.canonicalFile, bundle.base.canonicalFile.parentFile)
        assertFalse(target.exists())
    }

    @Test fun duplicateLeafNamesFromDifferentFoldersStaySeparate() {
        val archive = File(temp.root, "dupes.apks")
        writeBundle(
            archive,
            listOf(
                "a/base.apk" to apkBytes("one"),
                "b/base.apk" to apkBytes("two")
            )
        )

        val bundle = ApkContainer.open(archive, temp.root)

        assertEquals(2, bundle.allApks.size)
        assertTrue(bundle.allApks.all { it.canonicalFile.parentFile == bundle.workDir.canonicalFile })
        assertEquals(2, bundle.allApks.map { it.name }.toSet().size)
    }

    @Test fun weirdCharactersInEntryNamesAreSanitized() {
        val archive = File(temp.root, "weird.apks")
        writeBundle(
            archive,
            listOf("splits/con fig:arm64*star?.apk" to apkBytes("base"))
        )

        val bundle = ApkContainer.open(archive, temp.root)

        assertTrue(bundle.base.name.matches(Regex("[A-Za-z0-9._()-]+\\.apk")))
        assertEquals(bundle.workDir.canonicalFile, bundle.base.canonicalFile.parentFile)
    }

    @Test
    fun getDexFilesListsDexEntriesOfValidApkInOnePass() {
        val apk = File(temp.root, "sample.apk")
        apk.writeBytes(apkBytes("base"))
        assertEquals(listOf("classes.dex"), ApkContainer.getDexFiles(apk))
    }

    @Test
    fun getDexFilesRejectsArchiveWithoutManifest() {
        // A .dex entry alone does not make an APK: the single-pass
        // manifest validation must still gate the listing.
        val notApk = File(temp.root, "not-an.apk")
        writeBundle(notApk, listOf("classes.dex" to byteArrayOf(1, 2, 3)))
        assertTrue(ApkContainer.getDexFiles(notApk).isEmpty())
    }

    @Test
    fun getDexFilesReturnsEmptyForApkWithoutDex() {
        val apk = File(temp.root, "split.apk")
        java.util.zip.ZipOutputStream(apk.outputStream()).use { zip ->
            zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zip.write("manifest".toByteArray())
            zip.closeEntry()
        }
        assertTrue(ApkContainer.isApk(apk))
        assertTrue(ApkContainer.getDexFiles(apk).isEmpty())
    }

    @Test(expected = IllegalArgumentException::class)
    fun tooManyBundleEntriesAreRejected() {
        val archive = File(temp.root, "flood.apks")
        val entries = (0..128).map { i -> "split$i.apk" to apkBytes("x$i") }
        writeBundle(archive, entries)

        ApkContainer.open(archive, temp.root)
    }

    @Test(expected = IllegalArgumentException::class)
    fun highCompressionRatioEntryIsRejectedAsBombSuspect() {
        val archive = File(temp.root, "bomb.apks")
        // 4 MiB of zeros deflates to a few KB: ratio far above the limit.
        writeBundle(archive, listOf("base.apk" to ByteArray(4 * 1024 * 1024)))

        ApkContainer.open(archive, temp.root)
    }

    private fun writeBundle(file: File, entries: List<Pair<String, ByteArray>>) {
        ZipOutputStream(file.outputStream()).use { zip ->
            for ((name, bytes) in entries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
    }

    private fun apkBytes(manifestText: String): ByteArray {
        val output = ByteArrayOutputStream()
        ZipOutputStream(output).use { zip ->
            zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zip.write(manifestText.toByteArray())
            zip.closeEntry()
            zip.putNextEntry(ZipEntry("classes.dex"))
            zip.write(byteArrayOf(1, 2, 3))
            zip.closeEntry()
        }
        return output.toByteArray()
    }
}
