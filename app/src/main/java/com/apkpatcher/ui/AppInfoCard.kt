package com.apkpatcher.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.AppInfo
import com.apkpatcher.analyzer.AppProfile
import java.util.Locale

@Composable
fun AppInfoCard(
    appInfo: AppInfo?,
    targetName: String?,
    results: List<AnalysisResult>,
    isScanning: Boolean,
    hasScanned: Boolean = true,
    profile: AppProfile? = null
) {
    val patchable = results.count {
        it.patchable && (
            it.patchEngine != null ||
                it.type == AnalysisResult.Type.PAIRIP_GUARD ||
                it.type == AnalysisResult.Type.PAIRIP_NATIVE ||
                (profile?.dexPatchable ?: true)
        )
    }
    val root = results.count { it.type == AnalysisResult.Type.ROOT_GATE }
    val title = appInfo?.label?.takeIf { it.isNotBlank() } ?: targetName ?: "Target APK"
    val pkg = appInfo?.packageName
    val meta = appMetaLine(appInfo)

    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f)),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.Top
            ) {
                val icon = appInfo?.icon
                if (icon != null) {
                    Image(
                        bitmap = remember(icon) { icon.asImageBitmap() },
                        contentDescription = null,
                        modifier = Modifier.size(52.dp).clip(RoundedCornerShape(12.dp)),
                        contentScale = ContentScale.Crop
                    )
                } else {
                    Box(
                        modifier = Modifier
                            .size(52.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            title.take(1).uppercase(Locale.getDefault()),
                            color = MaterialTheme.colorScheme.primary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 18.sp
                        )
                    }
                }

                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        title,
                        color = MaterialTheme.colorScheme.onSurface,
                        fontWeight = FontWeight.Bold,
                        fontSize = 15.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    if (!pkg.isNullOrBlank()) {
                        Spacer(Modifier.height(2.dp))
                        Text(
                            pkg,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.5.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    if (meta.isNotBlank()) {
                        Spacer(Modifier.height(3.dp))
                        Text(
                            meta,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontSize = 10.5.sp,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }

                Spacer(Modifier.width(8.dp))
                val scanned = hasScanned || results.isNotEmpty()
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(50.dp))
                        .background(
                            if (scanned) Green().copy(alpha = 0.16f)
                            else MaterialTheme.colorScheme.surfaceVariant
                        )
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        if (scanned) "${results.size} findings" else "Not scanned",
                        color = if (scanned) Green() else MaterialTheme.colorScheme.onSurfaceVariant,
                        fontWeight = FontWeight.Bold,
                        fontSize = 12.sp,
                        maxLines = 1
                    )
                }
            }

            Spacer(Modifier.height(10.dp))
            Box(Modifier.fillMaxWidth().height(1.dp).background(MaterialTheme.colorScheme.surfaceVariant))
            Spacer(Modifier.height(10.dp))
            Text(
                when {
                    isScanning -> if (results.isNotEmpty()) {
                        "Scanning… ${results.size} finding(s) so far"
                    } else {
                        "Scanning…"
                    }
                    !hasScanned -> "Info loaded · tap Scan & analyze to find gates"
                    else -> "$patchable patchable · $root root gates"
                },
                color = if (root > 0) Gold() else MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 12.sp
            )
            if (isScanning) {
                Spacer(Modifier.height(8.dp))
                LinearProgressIndicator(
                    modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(2.dp)),
                    color = MaterialTheme.colorScheme.primary,
                    trackColor = MaterialTheme.colorScheme.surfaceVariant
                )
            }
        }
    }
}

private fun appMetaLine(info: AppInfo?): String {
    if (info == null) return ""
    val parts = ArrayList<String>()
    if (info.apkSizeBytes > 0) parts.add(formatBytes(info.apkSizeBytes))
    val ver = info.versionName
    val code = info.versionCode
    if (!ver.isNullOrBlank()) {
        parts.add("v$ver" + if (code != null) " ($code)" else "")
    } else if (code != null) {
        parts.add("code $code")
    }
    if (info.minSdk != null) parts.add("minSdk ${info.minSdk}")
    if (info.targetSdk != null) parts.add("targetSdk ${info.targetSdk}")
    if (info.splitCount > 0) parts.add("${info.splitCount + 1} APKs")
    return parts.joinToString(" · ")
}

private fun formatBytes(bytes: Long): String {
    val mb = bytes / (1024.0 * 1024.0)
    return if (mb >= 1.0) {
        String.format(Locale.US, "%.1f MB", mb)
    } else {
        String.format(Locale.US, "%.0f KB", bytes / 1024.0)
    }
}
