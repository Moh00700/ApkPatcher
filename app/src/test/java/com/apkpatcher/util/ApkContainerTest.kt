package com.apkpatcher.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ApkContainerTest {
    @get:Rule val temp = TemporaryFolder()

    @Test fun standaloneApkIsAcceptedWithoutExtraction() {
        val apk = File(temp.root, "standalone.apk")
        writeApk(apk)
        val bundle = ApkContainer.open(apk, temp.root)
        assertFalse(bundle.isContainer)
        assertEquals(apk, bundle.base)
        assertTrue(bundle.splits.isEmpty())
    }

    @Test fun bundleFindsBaseAndKeepsSplitsDeterministically() {
        val archive = File(temp.root, "sample.apks")
        ZipOutputStream(archive.outputStream()).use { zip ->
            zip.putNextEntry(ZipEntry("splits/config.arm64_v8a.apk"))
            zip.write(apkBytes("split"))
            zip.closeEntry()
            zip.putNextEntry(ZipEntry("splits/base.apk"))
            zip.write(apkBytes("base"))
            zip.closeEntry()
        }
        val bundle = ApkContainer.open(archive, temp.root)
        assertTrue(bundle.isContainer)
        assertEquals("base.apk", bundle.base.name)
        assertEquals(1, bundle.splits.size)
        assertTrue(bundle.splits.single().name.contains("config.arm64"))
    }

    @Test fun archivePathIsFlattenedDuringExtraction() {
        val archive = File(temp.root, "traversal.xapk")
        ZipOutputStream(archive.outputStream()).use { zip ->
            zip.putNextEntry(ZipEntry("../../outside/base.apk"))
            zip.write(apkBytes("base"))
            zip.closeEntry()
        }
        val bundle = ApkContainer.open(archive, temp.root)
        assertTrue(bundle.base.canonicalPath.startsWith(bundle.workDir.canonicalPath + File.separator))
        assertFalse(File(temp.root, "outside/base.apk").exists())
    }

    @Test(expected = IllegalArgumentException::class)
    fun bundleWithoutApksIsRejected() {
        val archive = File(temp.root, "empty.apkm")
        ZipOutputStream(archive.outputStream()).use { zip ->
            zip.putNextEntry(ZipEntry("metadata.json"))
            zip.write("{}".toByteArray())
            zip.closeEntry()
        }
        ApkContainer.open(archive, temp.root)
    }

    private fun writeApk(file: File) = file.writeBytes(apkBytes("test"))

    private fun apkBytes(manifestText: String): ByteArray {
        val output = java.io.ByteArrayOutputStream()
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
