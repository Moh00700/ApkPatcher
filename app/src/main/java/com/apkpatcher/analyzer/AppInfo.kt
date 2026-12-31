package com.apkpatcher.analyzer

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.drawable.Drawable
import android.os.Build
import android.util.Base64
import androidx.core.graphics.createBitmap
import java.io.ByteArrayOutputStream
import java.io.File

@kotlinx.serialization.Serializable
data class AppInfo(
    val label: String? = null,
    val packageName: String? = null,
    val versionName: String? = null,
    val versionCode: Long? = null,
    val minSdk: Int? = null,
    val targetSdk: Int? = null,
    val apkSizeBytes: Long = 0L,
    val splitCount: Int = 0,
    @kotlinx.serialization.Transient val icon: Bitmap? = null
)

/** Reads package label, icon, version and SDK levels straight from the APK archive. */
object AppInfoReader {

    /**
     * Lenient package-name shape check: non-blank, at most 255 chars, only
     * ASCII letters/digits/underscore/dot, and no leading, trailing or
     * doubled dots (which would mean an empty segment). Deliberately looser
     * than a strict reverse-domain regex and with no android./com.android.
     * blacklist — PackageManager has already parsed the manifest, and those
     * prefixes can be legitimate patch targets. This only rejects shapes
     * that indicate a corrupted/malformed manifest.
     */
    private fun isValidPackageName(packageName: String?): Boolean {
        if (packageName.isNullOrBlank() || packageName.length > 255) return false
        if (packageName.startsWith('.') || packageName.endsWith('.') || ".." in packageName) {
            return false
        }
        return packageName.all { ch ->
            ch in 'a'..'z' || ch in 'A'..'Z' || ch in '0'..'9' || ch == '_' || ch == '.'
        }
    }

    fun read(context: Context, baseApk: File, sourceFile: File, splitCount: Int): AppInfo {
        val fallback = AppInfo(
            apkSizeBytes = sourceFile.length(),
            splitCount = splitCount
        )
        return try {
            val pm = context.packageManager
            val info = pm.getPackageArchiveInfo(baseApk.absolutePath, 0) ?: return fallback
            val packageName = info.packageName
            if (!isValidPackageName(packageName)) return fallback
            val app = info.applicationInfo
            var label: String? = null
            var icon: Bitmap? = null
            if (app != null) {
                app.sourceDir = baseApk.absolutePath
                app.publicSourceDir = baseApk.absolutePath
                label = try {
                    app.loadLabel(pm).toString()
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
                packageName = packageName,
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
        val bitmap = createBitmap(size, size, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        drawable.setBounds(0, 0, size, size)
        drawable.draw(canvas)
        return bitmap
    }
}

/** Encodes an app icon as a small base64 PNG for local scan history. */
fun encodeAppIconBase64(bitmap: Bitmap?): String? {
    if (bitmap == null) return null
    return try {
        val out = ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
        Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
    } catch (_: Throwable) {
        null
    }
}

/** Decodes an icon saved by [encodeAppIconBase64]; returns null when missing or corrupt. */
fun decodeAppIcon(raw: String?): Bitmap? {
    if (raw.isNullOrBlank()) return null
    return try {
        val bytes = Base64.decode(raw, Base64.DEFAULT)
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
    } catch (_: Throwable) {
        null
    }
}
