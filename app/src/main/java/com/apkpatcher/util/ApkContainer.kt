package com.apkpatcher.util

import java.io.File
import java.io.FileOutputStream
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/** One selectable split in the split picker. */
data class SplitChoice(
    val name: String,
    val sizeBytes: Long,
    val excluded: Boolean
)

/** A validated APK or an extracted split-APK bundle. */
data class ApkBundle(
    val source: File,
    val isContainer: Boolean,
    val base: File,
    val splits: List<File>,
    val workDir: File,
    /** Split file names deselected in the split picker; excluded from scans/patches. */
    val excludedSplitNames: Set<String> = emptySet()
) {
    /** Splits currently included by the picker (base is always included). */
    val activeSplits: List<File>
        get() = splits.filter { it.name !in excludedSplitNames }

    val allApks: List<File> get() = listOf(base) + activeSplits
}

/**
 * Defensive importer for APK, APKS, APKM, XAPK and ZIP containers.
 * All archive paths are flattened to safe filenames; extraction is bounded by
 * both declared and actual byte counts so ZIP bombs and path traversal cannot
 * escape the private cache directory.
 */
object ApkContainer {
    private const val MAX_SOURCE_BYTES = 2L * 1024 * 1024 * 1024
    private const val MAX_BUNDLE_APKS = 128
    private const val MAX_ENTRY_BYTES = 1536L * 1024 * 1024
    private const val MAX_TOTAL_EXTRACT_BYTES = 2560L * 1024 * 1024
    private const val MAX_MANIFEST_BYTES = 16L * 1024 * 1024
    private const val MAX_COMPRESSION_RATIO = 1000L

    fun open(source: File, cacheDir: File): ApkBundle {
        require(source.exists() && source.isFile && source.canRead()) {
            "The selected file is missing or cannot be read. Please select it again."
        }
        require(source.length() in 1..MAX_SOURCE_BYTES) {
            "The selected file is empty or exceeds the ${formatMb(MAX_SOURCE_BYTES)} import limit."
        }

        if (isApk(source)) {
            // No extraction directory is needed for a standalone APK.
            return ApkBundle(source, false, source, emptyList(), cacheDir)
        }

        val workDir = File(
            cacheDir,
            "bundle_${System.currentTimeMillis()}_${source.length()}_" +
                java.util.UUID.randomUUID().toString().take(8)
        )
        if (!workDir.mkdirs() && !workDir.isDirectory) {
            throw IllegalStateException("Could not create temporary storage for this APK bundle.")
        }

        try {
            val apkEntries = ZipFile(source).use { zip ->
                val entries = zip.entries().asSequence()
                    .filter { !it.isDirectory && it.name.endsWith(".apk", ignoreCase = true) }
                    .toList()
                if (entries.isEmpty()) {
                    throw IllegalArgumentException("No APK files were found inside ${source.name}.")
                }
                if (entries.size > MAX_BUNDLE_APKS) {
                    throw IllegalArgumentException("The bundle contains too many APK files (${entries.size}; maximum $MAX_BUNDLE_APKS).")
                }
                entries
            }

            val extracted = ArrayList<Pair<String, File>>(apkEntries.size)
            var totalBytes = 0L
            ZipFile(source).use { zip ->
                for (candidate in apkEntries) {
                    val entry = zip.getEntry(candidate.name)
                        ?: throw IllegalStateException("An APK entry disappeared while reading the bundle.")
                    val declared = entry.size
                    val compressed = entry.compressedSize
                    if (declared < -1L || declared > MAX_ENTRY_BYTES) {
                        throw IllegalArgumentException("${entry.name} exceeds the per-APK extraction limit.")
                    }
                    if (declared > 1024 * 1024 && compressed > 0 && declared / compressed.coerceAtLeast(1L) > MAX_COMPRESSION_RATIO) {
                        throw IllegalArgumentException("${entry.name} has an unsafe compression ratio and was rejected.")
                    }
                    if (declared >= 0 && totalBytes + declared > MAX_TOTAL_EXTRACT_BYTES) {
                        throw IllegalArgumentException("The APK bundle exceeds the total extraction limit.")
                    }

                    val output = uniqueFile(workDir, safeApkName(entry.name))
                    // Defence in depth: flattened names already prevent
                    // traversal, but assert the canonical destination stays
                    // inside the bundle work directory regardless.
                    require(output.canonicalFile.parentFile == workDir.canonicalFile) {
                        "Unsafe bundle entry path."
                    }
                    var written = 0L
                    try {
                        zip.getInputStream(entry).use { input ->
                            FileOutputStream(output).use { out ->
                                val buffer = ByteArray(128 * 1024)
                                while (true) {
                                    val count = input.read(buffer)
                                    if (count < 0) break
                                    written += count
                                    totalBytes += count
                                    if (written > MAX_ENTRY_BYTES || totalBytes > MAX_TOTAL_EXTRACT_BYTES) {
                                        throw IllegalArgumentException("The APK bundle is larger than the safe extraction limit.")
                                    }
                                    out.write(buffer, 0, count)
                                }
                                out.fd.sync()
                            }
                        }
                        if (declared >= 0 && written != declared) {
                            throw IllegalArgumentException("${entry.name} is incomplete or corrupted (size mismatch).")
                        }
                        if (!isApk(output)) {
                            throw IllegalArgumentException("${entry.name} is not a valid APK archive (AndroidManifest.xml is missing or invalid).")
                        }
                        extracted += entry.name to output
                    } catch (t: Throwable) {
                        output.delete()
                        throw t
                    }
                }
            }

            if (extracted.isEmpty()) {
                throw IllegalArgumentException("The bundle does not contain any valid APK files.")
            }

            val basePair = extracted.firstOrNull {
                it.first.substringAfterLast('/').equals("base.apk", ignoreCase = true)
            } ?: extracted.firstOrNull {
                val leaf = it.first.substringAfterLast('/').lowercase(Locale.ROOT)
                leaf.startsWith("base_") || leaf == "universal.apk"
            } ?: extracted.maxByOrNull { it.second.length() }
                ?: throw IllegalArgumentException("Could not identify a base APK in this bundle.")

            val splits = extracted.filter { it.second != basePair.second }
                .sortedBy { it.first.lowercase(Locale.ROOT) }
                .map { it.second }
            return ApkBundle(source, true, basePair.second, splits, workDir)
        } catch (t: Throwable) {
            workDir.deleteRecursively()
            throw when (t) {
                is IllegalArgumentException -> t
                is IllegalStateException -> t
                else -> IllegalStateException("Could not safely read ${source.name}: ${t.message ?: "invalid archive"}", t)
            }
        }
    }

    /** Checks the ZIP directory and validates that AndroidManifest.xml is readable and non-empty. */
    fun isApk(file: File): Boolean {
        if (!file.isFile || file.length() <= 0L) return false
        return try {
            ZipFile(file).use { zip ->
                val manifest = zip.getEntry("AndroidManifest.xml") ?: return false
                manifestReadable(zip, manifest)
            }
        } catch (_: Exception) {
            false
        }
    }

    /**
     * True when [manifest] is a readable, non-empty entry within the size
     * bound: reading it must yield exactly its declared size.
     */
    private fun manifestReadable(zip: ZipFile, manifest: ZipEntry): Boolean {
        if (manifest.isDirectory || manifest.size == 0L || manifest.size > MAX_MANIFEST_BYTES) return false
        return zip.getInputStream(manifest).use { input ->
            val buffer = ByteArray(8192)
            var total = 0L
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                total += count
                if (total > MAX_MANIFEST_BYTES) return false
            }
            total > 0L && (manifest.size < 0L || total == manifest.size)
        }
    }

    private fun safeApkName(raw: String): String {
        // Flatten all archive paths; never construct an output path from an entry path.
        val leaf = raw.substringAfterLast('/').substringAfterLast('\\')
        val cleaned = leaf.replace(Regex("[^A-Za-z0-9._()-]"), "_").trim('.', ' ')
        val bounded = when {
            cleaned.isBlank() -> "split.apk"
            cleaned.length <= 80 -> cleaned
            else -> cleaned.removeSuffix(".apk").take(75) + ".apk"
        }
        return if (bounded.endsWith(".apk", true)) bounded else "$bounded.apk"
    }

    private fun uniqueFile(dir: File, name: String): File {
        var candidate = File(dir, name)
        var index = 1
        while (candidate.exists()) candidate = File(dir, "${index++}_$name")
        return candidate
    }

    private fun formatMb(bytes: Long): String =
        String.format(Locale.US, "%.0f MB", bytes / (1024.0 * 1024.0))
        
    /**
     * Extract all DEX file names from an APK file for validation purposes.
     * Single ZIP pass: the manifest is validated (as in [isApk]) and the
     * dex entries are listed from the same open archive, instead of
     * opening the file twice.
     */
    fun getDexFiles(apkFile: File): List<String> {
        if (!apkFile.isFile || apkFile.length() <= 0L) return emptyList()
        return try {
            ZipFile(apkFile).use { zip ->
                val manifest = zip.getEntry("AndroidManifest.xml") ?: return emptyList()
                if (!manifestReadable(zip, manifest)) return emptyList()
                zip.entries().asSequence()
                    .filter { !it.isDirectory && it.name.endsWith(".dex", ignoreCase = true) }
                    .map { it.name }
                    .toList()
            }
        } catch (_: Exception) {
            emptyList()
        }
    }
}
