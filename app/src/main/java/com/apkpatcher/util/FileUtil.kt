package com.apkpatcher.util

import kotlinx.coroutines.CancellationException
import android.content.Context
import android.net.Uri
import android.os.storage.StorageManager
import android.provider.OpenableColumns
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipFile

/** Largest picked file we copy into cache before analysing. */
private const val MAX_PICK_BYTES = 2L * 1024 * 1024 * 1024

object FileUtil {
    private val SUPPORTED_EXTENSIONS = setOf("apk", "apks", "xapk", "apkm", "zip")

    /**
     * Friendly reason to reject an obviously unsupported pick before copying it.
     * Returns null when the name is unknown or the extension is supported.
     */
    fun rejectReason(uri: Uri, context: Context): String? {
        val name = displayName(uri, context) ?: return null
        val ext = name.substringAfterLast('.', "").lowercase()
        if (ext.isEmpty() || ext in SUPPORTED_EXTENSIONS) return null
        return "Unsupported file .$ext \u2014 pick an .apk, .apks, .xapk or .apkm file."
    }

    /**
     * Copies the picked content URI into cache. Throws [IllegalStateException] with a
     * user-facing message when the file is too large or there is not enough free
     * space before copying; returns null on ordinary I/O failure.
     */
    fun copyUriToCache(
        uri: Uri,
        context: Context,
        maxBytes: Long = MAX_PICK_BYTES,
        job: kotlinx.coroutines.Job? = null
    ): File? {
        val dir = File(context.cacheDir, "picks/${System.currentTimeMillis()}")
        return try {
            dir.mkdirs()
            val name = safeName(displayName(uri, context))
            val cacheFile = File(dir, name)
            val declaredSize = sizeOf(uri, context)
            if (declaredSize != null) {
                if (declaredSize > maxBytes) {
                    throw IllegalStateException(
                        "File is too large (${formatMb(declaredSize)}). Maximum supported size is ${formatMb(maxBytes)}."
                    )
                }
                if (allocatableBytes(context, dir) < declaredSize + 32L * 1024 * 1024) {
                    throw IllegalStateException(
                        "Not enough free storage to copy this file (${formatMb(declaredSize)} needed)."
                    )
                }
            }
            val input = context.contentResolver.openInputStream(uri)
                ?: throw IllegalStateException("Could not open the selected file.")
            input.use { ins ->
                FileOutputStream(cacheFile).use { out ->
                    val buf = ByteArray(256 * 1024)
                    var copied = 0L
                    while (true) {
                        if (job?.isActive == false) throw CancellationException()
                        val n = ins.read(buf)
                        if (n < 0) break
                        copied += n
                        if (copied > maxBytes) {
                            throw IllegalStateException(
                                "File is too large. Maximum supported size is ${formatMb(maxBytes)}."
                            )
                        }
                        out.write(buf, 0, n)
                    }
                }
            }
            // Every supported pick (.apk/.apks/.xapk/.apkm/.zip) is a ZIP
            // archive. Opening the copy just written validates its central
            // directory, so a truncated/corrupt copy fails here with a clear
            // message instead of a cryptic manifest error later.
            zipError(cacheFile)?.let { problem ->
                throw IllegalStateException(problem)
            }
            cacheFile
        } catch (e: CancellationException) {
            dir.deleteRecursively()
            throw e
        } catch (e: IllegalStateException) {
            dir.deleteRecursively()
            throw e
        } catch (e: Exception) {
            dir.deleteRecursively()
            null
        }
    }

    /**
     * Null when [file] opens as a non-empty ZIP archive, otherwise a short
     * human-readable reason. A valid empty ZIP is 22 bytes, so anything
     * shorter cannot be a complete archive.
     */
    private fun zipError(file: File): String? {
        if (!file.isFile || file.length() < 22L) {
            return "The selected file is empty or incomplete. Please select it again."
        }
        return try {
            ZipFile(file).use { zip ->
                if (!zip.entries().hasMoreElements()) {
                    "The selected file is an empty archive. Please select an APK or bundle that contains an APK."
                } else {
                    null
                }
            }
        } catch (e: Exception) {
            "The selected file is not a valid APK/ZIP archive (corrupted or truncated): " +
                (e.message ?: e.javaClass.simpleName)
        }
    }

    /**
     * Free space the system can make available for [dir], including cache it
     * may clear on our behalf when allocating. Falls back to plain free space.
     */
    internal fun allocatableBytes(context: Context, dir: File): Long {
        val storage = context.getSystemService(StorageManager::class.java)
        if (storage != null) {
            try {
                return storage.getAllocatableBytes(storage.getUuidForPath(dir))
            } catch (_: Exception) {
                // Fall through to filesystem free space. Broader than
                // IOException/SecurityException on purpose:
                // getUuidForPath throws IllegalArgumentException for paths
                // not on a known volume, and under Robolectric its shadow
                // StorageManager NPEs inside getUuidForPath (null array) —
                // neither must break import/patch space checks.
            }
        }
        return dir.freeSpace
    }

    /** Deletes old cache picks, extracted bundles and patcher temp work dirs. */
    fun cleanStaleCache(cacheDir: File, maxAgeMs: Long = 60L * 60 * 1000) {
        try {
            val cutoff = System.currentTimeMillis() - maxAgeMs
            File(cacheDir, "picks").listFiles()?.forEach { dir ->
                if (dir.lastModified() < cutoff) dir.deleteRecursively()
            }
            cacheDir.listFiles()?.forEach { f ->
                val name = f.name
                val work = name.startsWith("bundle_") || name.startsWith("plan_") ||
                    name.startsWith("patch_") || name.startsWith("resign_") ||
                    name.startsWith("route_") || name.startsWith("dryrun_") ||
                    name.startsWith("installed-") ||
                    (name.startsWith("temp_") && name.endsWith(".apk"))
                if (work && f.lastModified() < cutoff) {
                    f.deleteRecursively()
                }
            }
        } catch (_: Throwable) {
            // Cache cleanup is best-effort.
        }
    }

    /** Total size in bytes of a directory tree (0 when unreadable). */
    fun directorySizeBytes(dir: File): Long = try {
        dir.walkTopDown().filter { it.isFile }.sumOf { it.length() }
    } catch (_: Throwable) {
        0L
    }

    /**
     * Deletes every child of [cacheDir] (imported picks, extracted bundles and
     * patcher temp work). Returns the approximate bytes freed. Callers holding
     * an extracted bundle from the cache must drop their reference first.
     */
    fun clearCacheContents(cacheDir: File): Long {
        val before = directorySizeBytes(cacheDir)
        try {
            cacheDir.listFiles()?.forEach { it.deleteRecursively() }
        } catch (_: Throwable) {
            // Best-effort: report whatever was actually freed.
        }
        return (before - directorySizeBytes(cacheDir)).coerceAtLeast(0L)
    }

    /** Keeps only the newest [keep] patch runs in the output directory. */
    fun pruneOldOutputs(dir: File, keep: Int = 3) {
        try {
            val stampRegex = Regex("-(\\d+)\\.(apk|apks)$")
            val stamped = dir.listFiles()?.filter { f ->
                f.isFile && (f.name.startsWith("patched-") ||
                    f.name.contains("-patched-") ||
                    f.name.startsWith("base-") || f.name.startsWith("split-")) &&
                    stampRegex.containsMatchIn(f.name)
            } ?: return
            if (stamped.isEmpty()) return
            val byStamp = stamped.groupBy { f ->
                stampRegex.find(f.name)?.groupValues?.get(1) ?: f.name
            }
            val keepStamps = byStamp.keys
                .sortedByDescending { it.toLongOrNull() ?: 0L }
                .take(keep)
                .toSet()
                .toMutableSet()
            // Never delete the most recently modified run, even if the
            // device clock moved backwards and its stamp sorts last.
            val newest = stamped.maxByOrNull { it.lastModified() }
            if (newest != null) {
                stampRegex.find(newest.name)?.groupValues?.get(1)?.let { keepStamps.add(it) }
            }
            byStamp.forEach { (stamp, group) ->
                if (stamp !in keepStamps) group.forEach { it.delete() }
            }
        } catch (_: Throwable) {
            // Output pruning is best-effort.
        }
    }

    private fun displayName(uri: Uri, context: Context): String? {
        return try {
            context.contentResolver
                .query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (index >= 0) cursor.getString(index) else null
                    } else {
                        null
                    }
                }
        } catch (_: Throwable) {
            null
        }
    }

    private fun sizeOf(uri: Uri, context: Context): Long? {
        return try {
            context.contentResolver
                .query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)
                ?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val index = cursor.getColumnIndex(OpenableColumns.SIZE)
                        if (index >= 0 && !cursor.isNull(index)) cursor.getLong(index) else null
                    } else {
                        null
                    }
                }
        } catch (_: Throwable) {
            null
        }
    }

    private fun formatMb(bytes: Long): String =
        String.format(java.util.Locale.US, "%.1f MB", bytes / (1024.0 * 1024.0))

    private fun safeName(raw: String?): String {
        val cleaned = (raw ?: "").trim()
            .replace(Regex("[^A-Za-z0-9._ ()\\-]"), "_")
            .trim('.', ' ')
        if (cleaned.isBlank()) return "picked.apk"
        if (cleaned.length <= 80) return cleaned
        val dot = cleaned.lastIndexOf('.')
        val ext = if (dot > 0 && cleaned.length - dot in 2..9) cleaned.substring(dot) else ""
        val base = cleaned.take(80 - ext.length).trimEnd('.', ' ')
        return (base.ifBlank { "picked" } + ext)
    }
}
