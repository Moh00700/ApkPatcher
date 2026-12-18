package com.apkpatcher.analyzer

import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.Drawable
import android.os.Build
import java.io.File

data class AppInfo(
    val label: String? = null,
    val packageName: String? = null,
    val versionName: String? = null,
    val versionCode: Long? = null,
    val minSdk: Int? = null,
    val targetSdk: Int? = null,
    val apkSizeBytes: Long = 0L,
    val splitCount: Int = 0,
    @field:Transient val icon: Bitmap? = null
)

/** Reads package label, icon, version and SDK levels straight from the APK archive. */
object AppInfoReader {
    fun read(context: Context, baseApk: File, sourceFile: File, splitCount: Int): AppInfo {
        val fallback = AppInfo(
            apkSizeBytes = sourceFile.length(),
            splitCount = splitCount
        )
        return try {
            val pm = context.packageManager
            val info = pm.getPackageArchiveInfo(baseApk.absolutePath, 0) ?: return fallback
            val app = info.applicationInfo
            var label: String? = null
            var icon: Bitmap? = null
            if (app != null) {
                app.sourceDir = baseApk.absolutePath
                app.publicSourceDir = baseApk.absolutePath
                label = try {
                    app.loadLabel(pm)?.toString()
                } catch (_: Throwable) {
                    null
                }
                icon = try {
                    app.loadIcon(pm)?.let { drawableToBitmap(it) }
                } catch (_: Throwable) {
                    null
                }
            }
            val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                info.longVersionCode
            } else {
                @Suppress("DEPRECATION")
                info.versionCode.toLong()
            }
            AppInfo(
                label = label,
                packageName = info.packageName,
                versionName = info.versionName,
                versionCode = code,
                minSdk = app?.minSdkVersion,
                targetSdk = app?.targetSdkVersion,
                apkSizeBytes = sourceFile.length(),
                splitCount = splitCount,
                icon = icon
            )
        } catch (_: Throwable) {
            fallback
        }
    }

    private fun drawableToBitmap(drawable: Drawable): Bitmap {
        val size = 128
        val bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        drawable.setBounds(0, 0, size, size)
        drawable.draw(canvas)
        return bitmap
    }
}
