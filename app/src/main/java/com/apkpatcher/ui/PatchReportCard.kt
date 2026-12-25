package com.apkpatcher.ui

import android.widget.Toast
import androidx.compose.material3.OutlinedCard

import androidx.compose.foundation.BorderStroke

import androidx.compose.material3.MaterialTheme

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.rememberCoroutineScope
import kotlinx.coroutines.launch
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import android.content.ClipData
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.toClipEntry
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.apkpatcher.patcher.ApkPatcher

@Composable
fun PatchReportCard(
    report: ApkPatcher.PatchReport,
    onShare: () -> Unit = {},
    onExport: () -> Unit = {}
) {
    var expanded by remember(report.output) { mutableStateOf(true) }
    val clipboard = LocalClipboard.current
    val clipboardScope = rememberCoroutineScope()
    val context = LocalContext.current

    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth().clickable { expanded = !expanded },
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    "Patch report",
                    color = goldColor(),
                    fontWeight = FontWeight.Bold,
                    fontSize = 11.sp,
                    letterSpacing = 1.sp
                )
                Spacer(Modifier.weight(1f))
                Text(
                    "${report.applied.size} applied · ${report.skipped.size} skipped",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 11.sp
                )
                Spacer(Modifier.width(6.dp))
                Text(if (expanded) "▲" else "▼", color = goldColor(), fontSize = 11.sp)
            }

            if (expanded) {
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(2.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextButton(
                        onClick = {
                            clipboardScope.launch {
                                clipboard.setClipEntry(
                                    ClipData.newPlainText("ApkPatcher report", report.toText()).toClipEntry()
                                )
                            }
                            Toast.makeText(context, "Copied report", Toast.LENGTH_SHORT).show()
                        }
                    ) {
                        Text(
                            "Copy report",
                            color = MaterialTheme.colorScheme.primary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 11.5.sp
                        )
                    }
                    TextButton(onClick = onShare) {
                        Text(
                            "Share",
                            color = MaterialTheme.colorScheme.primary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 11.5.sp
                        )
                    }
                    TextButton(onClick = onExport) {
                        Text(
                            "Export",
                            color = MaterialTheme.colorScheme.primary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 11.5.sp
                        )
                    }
                }
                Spacer(Modifier.height(4.dp))
                ReportSection(
                    title = "Applied",
                    color = greenColor(),
                    lines = report.applied,
                    emptyText = "No rewrites were applied."
                )
                Spacer(Modifier.height(9.dp))
                ReportSection(
                    title = "Skipped",
                    color = orangeColor(),
                    lines = report.skipped,
                    emptyText = "Nothing was skipped."
                )
                Spacer(Modifier.height(9.dp))
                ReportSection(
                    title = "Verification",
                    color = MaterialTheme.colorScheme.primary,
                    lines = report.verification,
                    emptyText = "No verification lines."
                )
            }
        }
    }
}

@Composable
private fun ReportSection(
    title: String,
    color: Color,
    lines: List<String>,
    emptyText: String
) {
    Text(
        title,
        color = color,
        fontWeight = FontWeight.Bold,
        fontSize = 11.sp,
        letterSpacing = 1.sp
    )
    Spacer(Modifier.height(5.dp))
    if (lines.isEmpty()) {
        Text(emptyText, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.5.sp)
    } else {
        Column {
            lines.forEach { line ->
                Box(
                    Modifier
                        .fillMaxWidth()
                        .padding(bottom = 3.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(color.copy(alpha = 0.08f))
                        .padding(horizontal = 8.dp, vertical = 5.dp)
                ) {
                    Text(
                        line,
                        color = MaterialTheme.colorScheme.onSurface,
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 11.sp,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}
