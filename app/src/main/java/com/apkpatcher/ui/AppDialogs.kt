package com.apkpatcher.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.apkpatcher.analyzer.decodeAppIcon
import com.apkpatcher.data.local.ScanRecord
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun HistoryDialog(
    records: List<ScanRecord>,
    onOpen: (ScanRecord) -> Unit,
    onRescan: (ScanRecord) -> Unit = {},
    onDelete: (Long) -> Unit,
    onClear: () -> Unit,
    onDismiss: () -> Unit
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(0.92f).fillMaxHeight(0.78f),
            shape = RoundedCornerShape(28.dp),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f)),
            colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(16.dp)) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            "Scan history",
                            color = MaterialTheme.colorScheme.onSurface,
                            fontWeight = FontWeight.Bold,
                            fontSize = 15.sp,
                            letterSpacing = 0.5.sp
                        )
                        Text(
                            "${records.size} saved · tap to load · ↻ rescans the file",
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontSize = 11.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    TextButton(onClick = onDismiss) {
                        Text("Close", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.Bold, fontSize = 11.5.sp)
                    }
                }
                Spacer(Modifier.height(8.dp))

                if (records.isEmpty()) {
                    Column(
                        modifier = Modifier.fillMaxWidth().weight(1f),
                        verticalArrangement = Arrangement.Center,
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Text("◷", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 36.sp)
                        Spacer(Modifier.height(10.dp))
                        Text(
                            "No saved scans yet",
                            color = MaterialTheme.colorScheme.onSurface,
                            fontWeight = FontWeight.Bold,
                            fontSize = 13.sp
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "Scan an APK and it will appear here.",
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontSize = 11.5.sp,
                            textAlign = TextAlign.Center
                        )
                    }
                } else {
                    LazyColumn(
                        modifier = Modifier.fillMaxWidth().weight(1f),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        items(records, key = { it.id }) { rec ->
                            HistoryRow(
                                rec = rec,
                                onOpen = { onOpen(rec) },
                                onRescan = { onRescan(rec) },
                                onDelete = { onDelete(rec.id) }
                            )
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    TextButton(onClick = onClear, modifier = Modifier.align(Alignment.End)) {
                        Text("Clear all", color = Red, fontWeight = FontWeight.Bold, fontSize = 11.sp)
                    }
                }
            }
        }
    }
}

@Composable
private fun HistoryRow(
    rec: ScanRecord,
    onOpen: () -> Unit,
    onRescan: () -> Unit,
    onDelete: () -> Unit
) {
    OutlinedCard(
        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).clickable(onClick = onOpen),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f)),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(12.dp),
            verticalAlignment = Alignment.Top
        ) {
            val iconBitmap = remember(rec.iconPng) { decodeAppIcon(rec.iconPng)?.asImageBitmap() }
            if (iconBitmap != null) {
                Image(
                    bitmap = iconBitmap,
                    contentDescription = null,
                    modifier = Modifier
                        .size(36.dp)
                        .clip(RoundedCornerShape(10.dp)),
                    contentScale = ContentScale.Crop
                )
            } else {
                Box(
                    modifier = Modifier
                        .size(36.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        (rec.appLabel ?: rec.fileName).take(1).uppercase(Locale.getDefault()),
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp
                    )
                }
            }
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    rec.appLabel ?: rec.fileName,
                    color = MaterialTheme.colorScheme.onSurface,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                val pkgLine = listOfNotNull(
                    rec.packageName,
                    rec.versionName?.let { "v$it" },
                    rec.versionCode?.let { "($it)" }
                ).joinToString(" · ")
                if (pkgLine.isNotBlank()) {
                    Text(
                        pkgLine,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(Modifier.height(2.dp))
                Text(
                    "${rec.findingCount} findings · ${rec.patchableCount} patchable · ${formatTimestamp(rec.scannedAt)}",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 10.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(Modifier.width(4.dp))
            if (!rec.sourceUri.isNullOrBlank()) {
                TextButton(onClick = onRescan) {
                    Text("↻", color = MaterialTheme.colorScheme.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                }
            }
            TextButton(onClick = onDelete) {
                Text("✕", color = Red, fontSize = 12.sp, fontWeight = FontWeight.Bold)
            }
        }
    }
}

@Composable
fun SettingsContent(
    autoSelectAll: Boolean,
    saveHistory: Boolean,
    appVersion: String,
    themeMode: ThemeMode = ThemeMode.CYBER,
    onThemeModeChange: (ThemeMode) -> Unit = {},
    onAutoSelectAllChange: (Boolean) -> Unit,
    onSaveHistoryChange: (Boolean) -> Unit,
    onOpenInstallSettings: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp)
    ) {
        SectionLabel("Appearance")
        Spacer(Modifier.height(10.dp))
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(28.dp),
            border = BorderStroke(1.dp, scheme.outline.copy(alpha = 0.55f)),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(18.dp)) {
                Text(
                    "Theme",
                    color = scheme.onSurface,
                    fontWeight = FontWeight.Bold,
                    fontSize = 17.sp
                )
                Spacer(Modifier.height(3.dp))
                Text(
                    "Colour theme: ${themeMode.displayName()}",
                    color = scheme.onSurfaceVariant,
                    fontSize = 12.5.sp
                )
                Spacer(Modifier.height(14.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceEvenly
                ) {
                    ThemeChoice(ThemeMode.AURORA, themeMode) { onThemeModeChange(it) }
                    ThemeChoice(ThemeMode.CYBER, themeMode) { onThemeModeChange(it) }
                    ThemeChoice(ThemeMode.OCEAN, themeMode) { onThemeModeChange(it) }
                }
            }
        }

        Spacer(Modifier.height(18.dp))
        SectionLabel("Preferences")
        Spacer(Modifier.height(10.dp))
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(28.dp),
            border = BorderStroke(1.dp, scheme.outline.copy(alpha = 0.55f)),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                PreferenceRow(
                    title = "Auto-select patchable findings",
                    subtitle = "Pre-check every gate the patcher can rewrite.",
                    checked = autoSelectAll,
                    onChange = onAutoSelectAllChange
                ) { ListIcon(color = it, modifier = Modifier.size(22.dp)) }
                PreferenceDivider()
                PreferenceRow(
                    title = "Save scan history",
                    subtitle = "Keep recent scans in the local database on this device.",
                    checked = saveHistory,
                    onChange = onSaveHistoryChange
                ) { ClockIcon(color = it, modifier = Modifier.size(22.dp)) }
                PreferenceDivider()
                PreferenceActionRow(
                    title = "Install permission",
                    subtitle = "Allow ApkPatcher to install patched APKs.",
                    actionLabel = "Open",
                    onClick = onOpenInstallSettings
                ) { ShieldIcon(color = it, ok = true, modifier = Modifier.size(22.dp)) }
            }
        }

        Spacer(Modifier.height(18.dp))
        Text(
            "ApkPatcher $appVersion",
            color = scheme.onSurfaceVariant,
            fontSize = 11.5.sp
        )
        Spacer(Modifier.height(3.dp))
        Text(
            "Local-only analyzer & patcher. History stays on this device.",
            color = scheme.onSurfaceVariant,
            fontSize = 10.5.sp
        )
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun PreferenceDivider() {
    Box(
        Modifier
            .fillMaxWidth()
            .padding(horizontal = 18.dp)
            .height(1.dp)
            .background(MaterialTheme.colorScheme.outline.copy(alpha = 0.45f))
    )
}

@Composable
private fun PreferenceRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
    icon: @Composable (Color) -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(44.dp)
                .clip(RoundedCornerShape(14.dp))
                .background(scheme.primaryContainer),
            contentAlignment = Alignment.Center
        ) {
            icon(scheme.primary)
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(title, color = scheme.onSurface, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
            Spacer(Modifier.height(2.dp))
            Text(subtitle, color = scheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 16.sp)
        }
        Spacer(Modifier.width(10.dp))
        Switch(
            checked = checked,
            onCheckedChange = onChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = scheme.onPrimary,
                checkedTrackColor = scheme.primary,
                uncheckedThumbColor = scheme.onSurfaceVariant,
                uncheckedTrackColor = scheme.surfaceVariant
            )
        )
    }
}

@Composable
private fun PreferenceActionRow(
    title: String,
    subtitle: String,
    actionLabel: String,
    onClick: () -> Unit,
    icon: @Composable (Color) -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(44.dp)
                .clip(RoundedCornerShape(14.dp))
                .background(scheme.primaryContainer),
            contentAlignment = Alignment.Center
        ) {
            icon(scheme.primary)
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(title, color = scheme.onSurface, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
            Spacer(Modifier.height(2.dp))
            Text(subtitle, color = scheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 16.sp)
        }
        Spacer(Modifier.width(6.dp))
        TextButton(onClick = onClick) {
            Text(actionLabel, color = scheme.primary, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
        }
    }
}

@Composable
private fun ThemeChoice(option: ThemeMode, current: ThemeMode, onSelect: (ThemeMode) -> Unit) {
    val scheme = MaterialTheme.colorScheme
    val selected = option == current
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = Modifier
            .width(88.dp)
            .clickable { onSelect(option) }
            .padding(vertical = 4.dp)
    ) {
        Box(contentAlignment = Alignment.TopEnd) {
            ThemePreviewCircle(option, selected)
            if (selected) {
                Box(
                    modifier = Modifier
                        .size(20.dp)
                        .clip(RoundedCornerShape(50.dp))
                        .background(scheme.primary),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        "\u2713",
                        color = scheme.onPrimary,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Black
                    )
                }
            }
        }
        Spacer(Modifier.height(7.dp))
        Text(
            option.displayName(),
            color = if (selected) scheme.primary else scheme.onSurfaceVariant,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
            fontSize = 12.5.sp
        )
    }
}

@Composable
private fun ThemePreviewCircle(mode: ThemeMode, selected: Boolean) {
    val colors = when (mode) {
        ThemeMode.AURORA -> listOf(
            Color(0xFFE3E0FF), Color(0xFFFFFFFF), Color(0xFFECECF4), Color(0xFF4F46E5)
        )
        ThemeMode.CYBER -> listOf(
            Color(0xFF0E1524), Color(0xFF131C2E), Color(0xFF24344D), Color(0xFF00E5FF)
        )
        ThemeMode.OCEAN -> listOf(
            Color(0xFF06121C), Color(0xFF12293D), Color(0xFF0B1E2E), Color(0xFF2DD4BF)
        )
    }
    val ringColor = MaterialTheme.colorScheme.primary
    Canvas(Modifier.size(58.dp)) {
        val topLeft = Offset.Zero
        // bottom-right, bottom-left, top-left, top-right quadrants
        drawArc(colors[3], 0f, 90f, true, topLeft, size)
        drawArc(colors[2], 90f, 90f, true, topLeft, size)
        drawArc(colors[0], 180f, 90f, true, topLeft, size)
        drawArc(colors[1], 270f, 90f, true, topLeft, size)
        if (selected) {
            drawCircle(
                color = ringColor,
                radius = size.minDimension / 2f - size.minDimension * 0.03f,
                center = Offset(size.width / 2f, size.height / 2f),
                style = Stroke(width = size.minDimension * 0.055f)
            )
        }
    }
}

private fun formatTimestamp(ts: Long): String =
    SimpleDateFormat("MMM d, HH:mm", Locale.getDefault()).format(Date(ts))
