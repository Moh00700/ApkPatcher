package com.apkpatcher.util

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import java.io.File
import java.io.FileOutputStream

object FileUtil {
    fun copyUriToCache(uri: Uri, context: Context): File? {
        return try {
            val dir = File(context.cacheDir, "picks/${System.currentTimeMillis()}")
            dir.mkdirs()
            val name = safeName(displayName(uri, context))
            val cacheFile = File(dir, name)
            val copied = context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(cacheFile).use { output -> input.copyTo(output) }
                true
            } ?: false
            if (copied) cacheFile else null
        } catch (e: Exception) {
            e.printStackTrace()
            null
        }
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
                    (name.startsWith("temp_") && name.endsWith(".apk"))
                if (work && f.lastModified() < cutoff) {
                    f.deleteRecursively()
                }
            }
        } catch (_: Throwable) {
            // Cache cleanup is best-effort.
        }
    }

    /** Keeps only the newest [keep] patch runs in the output directory. */
    fun pruneOldOutputs(dir: File, keep: Int = 3) {
        try {
            val files = dir.listFiles()?.filter { f ->
                f.isFile && (f.name.startsWith("patched-") ||
                    f.name.startsWith("base-") || f.name.startsWith("split-"))
            } ?: return
            val stampRegex = Regex("-(\\d+)\\.(apk|apks)$")
            val byStamp = files.groupBy { f ->
                stampRegex.find(f.name)?.groupValues?.get(1) ?: f.name
            }
            val keepStamps = byStamp.keys
                .sortedByDescending { it.toLongOrNull() ?: 0L }
                .take(keep)
                .toSet()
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
