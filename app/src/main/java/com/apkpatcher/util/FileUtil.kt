package com.apkpatcher.util

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import java.io.File
import java.io.FileOutputStream

object FileUtil {
    fun copyUriToCache(uri: Uri, context: Context): File? {
        return try {
            val inputStream = context.contentResolver.openInputStream(uri) ?: return null
            val dir = File(context.cacheDir, "picks/${System.currentTimeMillis()}")
            dir.mkdirs()
            val name = safeName(displayName(uri, context))
            val cacheFile = File(dir, name)
            FileOutputStream(cacheFile).use { output ->
                inputStream.use { input -> input.copyTo(output) }
            }
            cacheFile
        } catch (e: Exception) {
            e.printStackTrace()
            null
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
            .take(80)
        return cleaned.ifBlank { "picked.apk" }
    }
}
