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
 * bundle, extracts every contained .apk and picks the base split. Extraction is
 * bounded in count and total bytes so a malformed bundle cannot fill storage.
 */
object ApkContainer {
    private const val MAX_BUNDLE_APKS = 128
    private const val MAX_ENTRY_BYTES = 2L * 1024 * 1024 * 1024
    private const val MAX_TOTAL_EXTRACT_BYTES = 3L * 1024 * 1024 * 1024

    fun open(source: File, cacheDir: File): ApkBundle {
        val workDir = File(cacheDir, "bundle_${System.currentTimeMillis()}")
        workDir.mkdirs()

        if (isApk(source)) {
            return ApkBundle(source, false, source, emptyList(), workDir)
        }

        val apkEntryNames = try {
            ZipFile(source).use { zip ->
                zip.entries().asSequence()
                    .filter { !it.isDirectory && it.name.endsWith(".apk", ignoreCase = true) }
                    .map { it.name }
                    .toList()
            }
        } catch (t: Throwable) {
            workDir.deleteRecursively()
            throw IllegalStateException("Not an APK or APK bundle: ${source.name}")
        }
        if (apkEntryNames.isEmpty()) {
            workDir.deleteRecursively()
            throw IllegalStateException("No .apk files found inside ${source.name}")
        }
        if (apkEntryNames.size > MAX_BUNDLE_APKS) {
            workDir.deleteRecursively()
            throw IllegalStateException("Bundle contains too many APK files (${apkEntryNames.size}).")
        }

        val extracted = ArrayList<Pair<String, File>>()
        var totalBytes = 0L
        try {
            ZipFile(source).use { zip ->
                for (entryName in apkEntryNames) {
                    val entry = zip.getEntry(entryName) ?: continue
                    val declared = entry.size
                    if (declared > MAX_ENTRY_BYTES || (declared > 0 && totalBytes + declared > MAX_TOTAL_EXTRACT_BYTES)) {
                        throw IllegalStateException("Bundle entry ${entry.name} is too large to extract.")
                    }
                    val safe = safeApkName(entryName)
                    val out = uniqueFile(workDir, safe)
                    var entryBytes = 0L
                    zip.getInputStream(entry).use { input ->
                        FileOutputStream(out).use { output ->
                            val buf = ByteArray(256 * 1024)
                            while (true) {
                                val n = input.read(buf)
                                if (n < 0) break
                                entryBytes += n
                                totalBytes += n
                                if (entryBytes > MAX_ENTRY_BYTES || totalBytes > MAX_TOTAL_EXTRACT_BYTES) {
                                    throw IllegalStateException("Bundle is too large to extract.")
                                }
                                output.write(buf, 0, n)
                            }
                        }
                    }
                    if (isApk(out)) {
                        extracted.add(entryName to out)
                    } else {
                        out.delete()
                    }
                }
            }
        } catch (t: Throwable) {
            workDir.deleteRecursively()
            throw t
        }
        if (extracted.isEmpty()) {
            workDir.deleteRecursively()
            throw IllegalStateException("Bundle contains no valid APK (missing AndroidManifest.xml)")
        }

        val base = extracted.firstOrNull {
            it.first.substringAfterLast('/').equals("base.apk", ignoreCase = true)
        }?.second
            ?: extracted.firstOrNull { it.first.contains("base", ignoreCase = true) }?.second
            ?: extracted.maxByOrNull { it.second.length() }?.second
            ?: extracted.first().second

        val splits = extracted.map { it.second }.filter { it != base }
        return ApkBundle(source, true, base, splits, workDir)
    }

    fun isApk(file: File): Boolean = try {
        ZipFile(file).use { zip -> zip.getEntry("AndroidManifest.xml") != null }
    } catch (_: Throwable) {
        false
    }

    private fun safeApkName(raw: String): String {
        val base = raw.substringAfterLast('/')
        val cleaned = base.replace(Regex("[^A-Za-z0-9._()-]"), "_").trim('.')
        return when {
            cleaned.isBlank() -> "split.apk"
            cleaned.length <= 80 -> cleaned
            else -> cleaned.removeSuffix(".apk").take(75) + ".apk"
        }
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
