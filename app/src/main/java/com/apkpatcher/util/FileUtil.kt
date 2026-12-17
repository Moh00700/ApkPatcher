package com.apkpatcher.util

import android.content.Context
import android.net.Uri
import java.io.File
import java.io.FileOutputStream

object FileUtil {
    fun copyUriToCache(uri: Uri, context: Context): File? {
        return try {
            val inputStream = context.contentResolver.openInputStream(uri) ?: return null
            val cacheFile = File(context.cacheDir, "temp_${System.currentTimeMillis()}.apk")
            val outputStream = FileOutputStream(cacheFile)
            inputStream.copyTo(outputStream)
            inputStream.close()
            outputStream.close()
            cacheFile
        } catch (e: Exception) {
            e.printStackTrace()
            null
        }
    }
}
