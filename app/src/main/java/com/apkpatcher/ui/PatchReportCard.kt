package com.apkpatcher.ui
import com.apkpatcher.ui.theme.JetBrainsMonoFontFamily

import com.apkpatcher.R

import androidx.compose.ui.res.stringResource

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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.horizontalScroll
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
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
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.patcher.ApkPatcher

@Composable
fun PatchReportCard(
    report: ApkPatcher.PatchReport,
    onShare: () -> Unit = {},
    onExport: () -> Unit = {},
    onExportJson: () -> Unit = {},
    onRestore: (() -> Unit)? = null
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
        Column(
            Modifier.fillMaxWidth().padding(14.dp)
                .animateContentSize(rememberAppSpring())
        ) {
            val expandStateDesc = stringResource(
                if (expanded) R.string.a11y_expanded else R.string.a11y_collapsed
            )
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
                    .semantics {
                        role = Role.Button
                        stateDescription = expandStateDesc
                    }
                    .clickable { expanded = !expanded },
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    modifier = Modifier.semantics { heading() },
                    text = stringResource(R.string.report_title),
                    color = goldColor(),
                    fontWeight = FontWeight.Normal,
                    fontSize = 11.sp,
                    letterSpacing = 1.sp
                )
                Spacer(Modifier.weight(1f))
                Text(
                    stringResource(R.string.report_counts, report.applied.size, report.skipped.size),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 11.sp
                )
                Spacer(Modifier.width(6.dp))
                ExpandCollapseIcon(expanded = expanded, color = goldColor(), modifier = Modifier.size(16.dp))
            }

            if (expanded) {
                Spacer(Modifier.height(6.dp))
                // Horizontally scrollable on narrow phones: four text
                // actions never clip at 320-360dp, they scroll instead.
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(2.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextButton(
                        onClick = {
                            clipboardScope.launch {
                                clipboard.setClipEntry(
                                    ClipData.newPlainText(context.getString(R.string.report_clip_label), report.toText()).toClipEntry()
                                )
                            }
                            Toast.makeText(context, context.getString(R.string.report_copied), Toast.LENGTH_SHORT).show()
                        }
                    ) {
                        Text(
                            stringResource(R.string.action_copy_report),
                            color = MaterialTheme.colorScheme.primary,
                            fontWeight = FontWeight.Normal,
                            fontSize = 11.5.sp
                        )
                    }
                    TextButton(onClick = onShare) {
                        Text(
                            stringResource(R.string.action_share),
                            color = MaterialTheme.colorScheme.primary,
                            fontWeight = FontWeight.Normal,
                            fontSize = 11.5.sp
                        )
                    }
                    TextButton(onClick = onExport) {
                        Text(
                            stringResource(R.string.action_export),
                            color = MaterialTheme.colorScheme.primary,
                            fontWeight = FontWeight.Normal,
                            fontSize = 11.5.sp
                        )
                    }
                    TextButton(onClick = onExportJson) {
                        Text(
                            stringResource(R.string.action_json),
                            color = MaterialTheme.colorScheme.primary,
                            fontWeight = FontWeight.Normal,
                            fontSize = 11.5.sp
                        )
                    }
                    if (onRestore != null) {
                        TextButton(onClick = onRestore) {
                            Text(
                                stringResource(R.string.action_restore_original),
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                fontWeight = FontWeight.Normal,
                                fontSize = 11.5.sp
                            )
                        }
                    }
                }
                Spacer(Modifier.height(4.dp))
                ReportSection(
                    title = stringResource(R.string.report_applied),
                    color = greenColor(),
                    lines = report.applied,
                    emptyText = stringResource(R.string.report_empty_applied)
                )
                Spacer(Modifier.height(9.dp))
                ReportSection(
                    title = stringResource(R.string.report_skipped),
                    color = orangeColor(),
                    lines = report.skipped,
                    emptyText = stringResource(R.string.report_empty_skipped)
                )
                Spacer(Modifier.height(9.dp))
                ReportSection(
                    title = stringResource(R.string.report_verification),
                    color = MaterialTheme.colorScheme.primary,
                    lines = report.verification,
                    emptyText = stringResource(R.string.report_empty_verification)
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
        fontWeight = FontWeight.Normal,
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
                        fontWeight = FontWeight.Normal,
                        fontSize = 11.sp
                    )
                }
            }
        }
    }
}

/** Confirmation shown before patching: what will be rewritten, in short. */
@Composable
fun PatchSummaryDialog(
    findings: List<AnalysisResult>,
    plan: Map<String, ApkPatcher.PlannedPatch>,
    renameTo: String?,
    newPackage: String?,
    spoofInstallSource: Boolean,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val strategies = findings
        .mapNotNull { plan[it.methodSignature]?.strategy }
        .groupingBy { it }
        .eachCount()
        .entries
        .sortedByDescending { it.value }
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(0.92f),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surfaceContainerHigh)
        ) {
            Column(
                Modifier.fillMaxWidth().heightIn(max = 520.dp)
                    .verticalScroll(rememberScrollState())
                    .padding(16.dp)
            ) {
                Text(
                    stringResource(R.string.patch_summary_title),
                    color = scheme.primary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.sp,
                    letterSpacing = 0.5.sp
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    if (findings.isEmpty()) {
                        "Nothing selected to patch."
                    } else {
                        "${findings.size} finding(s) will be patched:"
                    },
                    color = scheme.onSurface,
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.Medium
                )
                if (strategies.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    strategies.forEach { (strategy, count) ->
                        Row(Modifier.fillMaxWidth().padding(bottom = 3.dp)) {
                            Text("•", color = scheme.primary, fontSize = 12.sp, fontWeight = FontWeight.Normal)
                            Spacer(Modifier.width(6.dp))
                            Text(
                                stringResource(R.string.patch_strategy_count, strategy.name, count),
                                color = scheme.onSurface,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Medium
                            )
                        }
                    }
                }
                if (renameTo != null) {
                    Spacer(Modifier.height(4.dp))
                    Text(
                        stringResource(R.string.patch_summary_app_name, renameTo),
                        color = scheme.onSurface,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium
                    )
                }
                if (newPackage != null) {
                    Spacer(Modifier.height(4.dp))
                    Text(
                        stringResource(R.string.patch_summary_package, newPackage),
                        color = scheme.onSurface,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium
                    )
                }
                if (spoofInstallSource) {
                    Spacer(Modifier.height(4.dp))
                    Text(
                        stringResource(R.string.patch_summary_install_source),
                        color = scheme.onSurface,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium
                    )
                }
                Spacer(Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextButton(onClick = onDismiss) {
                        Text(
                            stringResource(R.string.action_cancel),
                            color = scheme.onSurfaceVariant,
                            fontWeight = FontWeight.Normal,
                            fontSize = 11.5.sp
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    Button(
                        onClick = onConfirm,
                        shape = RoundedCornerShape(28.dp)
                    ) {
                        Text(stringResource(R.string.action_patch), fontWeight = FontWeight.Normal, fontSize = 11.5.sp)
                    }
                }
            }
        }
    }
}

@Composable
fun PairIpStripDialog(
    warning: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(0.92f),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surfaceContainerHigh)
        ) {
            Column(Modifier.fillMaxWidth().padding(16.dp)) {
                Text(
                    stringResource(R.string.pairip_remove_title),
                    color = scheme.primary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.sp,
                    letterSpacing = 0.5.sp
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    warning,
                    color = scheme.onSurfaceVariant,
                    fontSize = 12.5.sp,
                    lineHeight = 17.sp
                )
                Spacer(Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End
                ) {
                    TextButton(onClick = onDismiss) {
                        Text(stringResource(R.string.pairip_cancel_patch), fontWeight = FontWeight.Normal, fontSize = 12.sp)
                    }
                    Spacer(Modifier.width(8.dp))
                    Button(
                        onClick = onConfirm,
                        shape = RoundedCornerShape(28.dp)
                    ) {
                        Text(stringResource(R.string.pairip_patch_anyway), fontWeight = FontWeight.Normal, fontSize = 11.5.sp)
                    }
                }
            }
        }
    }
}
