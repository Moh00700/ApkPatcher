package com.apkpatcher.util

import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipFile

data class ApkBundle(
    val source: File,
    val isContainer: Boolean,
    val base: File,
    val splits: List<File>,
    val workDir: File
) {
    val allApks: List<File> get() = listOf(base) + splits
}

/**
 * Opens a picked file as an installable APK, or, when it is an .apks / .xapk / .zip
 * bundle, extracts every contained .apk and picks the base split.
 */
object ApkContainer {
    fun open(source: File, cacheDir: File): ApkBundle {
        val workDir = File(cacheDir, "bundle_${System.currentTimeMillis()}")
        workDir.mkdirs()

        if (isApk(source)) {
            return ApkBundle(source, false, source, emptyList(), workDir)
        }

        val apkEntries = try {
            ZipFile(source).use { zip ->
                zip.entries().asSequence()
                    .filter { !it.isDirectory && it.name.endsWith(".apk", ignoreCase = true) }
                    .toList()
            }
        } catch (t: Throwable) {
            throw IllegalStateException("Not an APK or APK bundle: ${source.name}")
        }
        if (apkEntries.isEmpty()) {
            throw IllegalStateException("No .apk files found inside ${source.name}")
        }

        val extracted = ArrayList<Pair<String, File>>()
        ZipFile(source).use { zip ->
            for (entry in apkEntries) {
                val safe = entry.name.substringAfterLast('/').ifBlank { "split.apk" }
                val out = uniqueFile(workDir, safe)
                zip.getInputStream(entry).use { input ->
                    FileOutputStream(out).use { output -> input.copyTo(output) }
                }
                if (isApk(out)) extracted.add(entry.name to out)
            }
        }
        if (extracted.isEmpty()) {
            throw IllegalStateException("Bundle contains no valid APK (missing AndroidManifest.xml)")
        }

        val base = extracted.firstOrNull {
            it.first.substringAfterLast('/').equals("base.apk", ignoreCase = true)
        }?.second
            ?: extracted.firstOrNull { it.first.contains("base", ignoreCase = true) }?.second
            ?: extracted.maxByOrNull { it.second.length() }!!.second

        val splits = extracted.map { it.second }.filter { it != base }
        return ApkBundle(source, true, base, splits, workDir)
    }

    fun isApk(file: File): Boolean = try {
        ZipFile(file).use { zip -> zip.getEntry("AndroidManifest.xml") != null }
    } catch (_: Throwable) {
        false
    }

    private fun uniqueFile(dir: File, name: String): File {
        var f = File(dir, name)
        var i = 1
        while (f.exists()) {
            f = File(dir, "${i++}_$name")
        }
        return f
    }
}
