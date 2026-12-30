package com.apkpatcher.ui

import com.apkpatcher.R

import androidx.compose.ui.res.stringResource

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.rememberCoroutineScope
import kotlinx.coroutines.launch
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import android.content.ClipData
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.toClipEntry
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics

import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.analyzer.EngineWorkflow

/**
 * Trailing clear (✕) control for search fields. Returns null when the field
 * is empty, so OutlinedTextField shows no trailing icon until text is typed.
 */
@Composable
internal fun searchClearIcon(query: String, onClear: () -> Unit): (@Composable () -> Unit)? {
    if (query.isEmpty()) return null
    return {
        val clearSearchCd = stringResource(R.string.widget_clear_search_cd)
        Box(
            modifier = Modifier
                .size(40.dp)
                .clip(RoundedCornerShape(50.dp))
                .semantics { contentDescription = clearSearchCd }
                .clickable(onClick = onClear),
            contentAlignment = Alignment.Center
        ) {
            CloseIcon(
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(14.dp)
            )
        }
    }
}

/**
 * A tappable filter chip with optional active state styling.
 */
@Composable
internal fun FilterChipBox(
    label: String,
    color: Color,
    active: Boolean,
    onClick: () -> Unit
) {
    Box(
        modifier = Modifier
            .heightIn(min = 40.dp)
            .clip(RoundedCornerShape(50.dp))
            .background(if (active) color.copy(alpha = 0.22f) else MaterialTheme.colorScheme.surfaceVariant)
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 8.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            label,
            color = if (active) color else MaterialTheme.colorScheme.onSurfaceVariant,
            fontWeight = FontWeight.Normal,
            fontSize = 10.sp,
            letterSpacing = 0.5.sp
        )
    }
}

/**
 * A tappable chip for one patch group. Shows how many findings in the group are
 * selected (e.g. "2/3") and is filled once the whole group is selected, so the
 * user can toggle an entire defense layer with one tap.
 */
@Composable
internal fun PatchGroupChip(
    label: String,
    color: Color,
    total: Int,
    selectedCount: Int,
    enabled: Boolean,
    onClick: () -> Unit
) {
    val allSelected = total > 0 && selectedCount == total
    val anySelected = selectedCount > 0
    val active = allSelected || anySelected
    Row(
        modifier = Modifier
            .clip(RoundedCornerShape(50.dp))
            .background(
                when {
                    allSelected -> color.copy(alpha = 0.30f)
                    anySelected -> color.copy(alpha = 0.16f)
                    else -> MaterialTheme.colorScheme.surfaceVariant
                }
            )
            .border(
                width = 1.dp,
                color = if (active) color.copy(alpha = 0.6f) else Color.Transparent,
                shape = RoundedCornerShape(50.dp)
            )
            .heightIn(min = 40.dp)
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            label,
            color = if (active) color else MaterialTheme.colorScheme.onSurfaceVariant,
            fontWeight = FontWeight.Normal,
            fontSize = 11.5.sp
        )
        Spacer(Modifier.width(6.dp))
        Text(
            stringResource(R.string.widget_counts, selectedCount, total),
            color = if (active) color else MaterialTheme.colorScheme.onSurfaceVariant,
            fontWeight = FontWeight.Normal,
            fontSize = 10.5.sp
        )
    }
}

/**
 * Notice shown when viewing history without a loaded APK.
 */
@Composable
internal fun HistoryNotice(canReload: Boolean, onReload: () -> Unit) {
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(12.dp)) {
            Text(
                stringResource(R.string.widget_history_banner),
                color = orangeColor(),
                fontSize = 11.5.sp
            )
            Spacer(Modifier.height(8.dp))
            if (canReload) {
                Button(
                    onClick = onReload,
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                    shape = RoundedCornerShape(28.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = orangeColor(),
                        contentColor = contrastingContentColor(orangeColor())
                    )
                ) {
                    Text(stringResource(R.string.widget_reload_scan), fontWeight = FontWeight.Normal, fontSize = 12.sp)
                }
            } else {
                Text(
                    stringResource(R.string.widget_no_saved_link),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 10.5.sp
                )
            }
        }
    }
}

/**
 * Banner summarising the detected engine profile (patchable / not).
 */
@Composable
internal fun ProfileBanner(profile: AppProfile) {
    val accent = if (profile.dexPatchable) tealColor() else orangeColor()
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    stringResource(R.string.widget_engine),
                    color = accent,
                    fontWeight = FontWeight.Normal,
                    fontSize = 10.sp,
                    letterSpacing = 1.sp
                )
                Spacer(Modifier.weight(1f))
                Text(
                    profile.label.uppercase(),
                    color = accent,
                    fontWeight = FontWeight.Normal,
                    fontSize = 10.5.sp,
                    letterSpacing = 0.5.sp
                )
            }
            Spacer(Modifier.height(6.dp))
            Text(profile.summary, color = MaterialTheme.colorScheme.onSurface, fontSize = 12.5.sp)
            profile.notes.forEach { note ->
                Spacer(Modifier.height(5.dp))
                Row {
                    Text("•", color = accent, fontSize = 12.sp)
                    Spacer(Modifier.width(6.dp))
                    Text(note, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.5.sp)
                }
            }
        }
    }
}

/**
 * Card showing the detected engine workflow (files, commands, steps) with copy support.
 */
@Composable
internal fun EngineWorkflowCard(workflow: EngineWorkflow) {
    val accent = tealColor()
    val clipboard = LocalClipboard.current
    val clipboardScope = rememberCoroutineScope()
    val context = LocalContext.current

    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Text(
                stringResource(R.string.widget_engine_workflow),
                color = accent,
                fontWeight = FontWeight.Normal,
                fontSize = 10.sp,
                letterSpacing = 1.sp
            )

            if (workflow.files.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                workflow.files.forEachIndexed { index, file ->
                    if (index > 0) Spacer(Modifier.height(6.dp))
                    Text(
                        file.role,
                        color = MaterialTheme.colorScheme.onSurface,
                        fontWeight = FontWeight.Normal,
                        fontSize = 11.5.sp
                    )
                    Text(
                        file.path,
                        color = accent,
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 10.5.sp
                    )
                    val meta = listOf(file.detail, workflowSizeLabel(file.sizeBytes))
                        .filter { it.isNotBlank() }
                        .joinToString(" · ")
                    if (meta.isNotBlank()) {
                        Text(meta, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.5.sp)
                    }
                }
            }

            if (workflow.commands.isNotEmpty()) {
                Spacer(Modifier.height(10.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        stringResource(R.string.widget_commands),
                        color = accent,
                        fontWeight = FontWeight.Normal,
                        fontSize = 10.sp,
                        letterSpacing = 1.sp
                    )
                    Spacer(Modifier.weight(1f))
                    TextButton(
                        onClick = {
                            clipboardScope.launch {
                                clipboard.setClipEntry(
                                    ClipData.newPlainText(
                                        context.getString(R.string.widget_commands_clip_label),
                                        workflow.commands.joinToString("\n")
                                    ).toClipEntry()
                                )
                            }
                            Toast.makeText(context, context.getString(R.string.widget_copied_commands), Toast.LENGTH_SHORT).show()
                        }
                    ) {
                        Text(stringResource(R.string.action_copy), color = accent, fontWeight = FontWeight.Normal, fontSize = 10.5.sp)
                    }
                }
                workflow.commands.forEach { command ->
                    Box(
                        Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(MaterialTheme.colorScheme.surface)
                            .padding(horizontal = 10.dp, vertical = 8.dp)
                    ) {
                        Text(
                            stringResource(R.string.widget_command_line, command),
                            color = MaterialTheme.colorScheme.onSurface,
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 10.5.sp
                        )
                    }
                    Spacer(Modifier.height(4.dp))
                }
            }

            if (workflow.steps.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        stringResource(R.string.widget_steps),
                        color = accent,
                        fontWeight = FontWeight.Normal,
                        fontSize = 10.sp,
                        letterSpacing = 1.sp
                    )
                    Spacer(Modifier.weight(1f))
                    TextButton(
                        onClick = {
                            clipboardScope.launch {
                                clipboard.setClipEntry(
                                    ClipData.newPlainText(
                                        context.getString(R.string.widget_steps_clip_label),
                                        workflowCopyText(workflow)
                                    ).toClipEntry()
                                )
                            }
                            Toast.makeText(context, context.getString(R.string.scan_copied_steps), Toast.LENGTH_SHORT).show()
                        }
                    ) {
                        Text(stringResource(R.string.action_copy_steps), color = accent, fontWeight = FontWeight.Normal, fontSize = 10.5.sp)
                    }
                }
                workflow.steps.forEachIndexed { index, step ->
                    Spacer(Modifier.height(5.dp))
                    Row {
                        Text(
                            "${index + 1}.",
                            color = accent,
                            fontWeight = FontWeight.Normal,
                            fontSize = 11.5.sp
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(step, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.5.sp)
                    }
                }
            }
        }
    }
}

/**
 * Progress card shown while patching is in progress.
 */
@Composable
internal fun PatchProgress(status: String?) {
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.primary)
            Spacer(Modifier.width(12.dp))
            Text(status ?: stringResource(R.string.widget_working), color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
        }
    }
}

/**
 * Card shown when a patched APK is ready, with install/share/export actions.
 */
@Composable
internal fun PatchedCard(
    path: String,
    onInstall: () -> Unit,
    onShareApk: () -> Unit,
    onExportApk: () -> Unit
) {
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Text(
                stringResource(R.string.widget_patched_ready),
                color = goldColor(),
                fontWeight = FontWeight.Normal,
                fontSize = 12.sp,
                letterSpacing = 0.5.sp
            )
            Spacer(Modifier.height(4.dp))
            Text(
                path,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 10.5.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(10.dp))
            Button(
                onClick = onInstall,
                modifier = Modifier.fillMaxWidth().height(48.dp),
                shape = RoundedCornerShape(28.dp),
                colors = ButtonDefaults.buttonColors(containerColor = goldColor(), contentColor = contrastingContentColor(goldColor()))
            ) {
                Text(stringResource(R.string.widget_install_patched), fontWeight = FontWeight.Medium, fontSize = 13.sp)
            }
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = onShareApk,
                    modifier = Modifier.weight(1f).height(48.dp),
                    shape = RoundedCornerShape(28.dp)
                ) {
                    Text(
                        stringResource(R.string.widget_share_apk),
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.Normal,
                        fontSize = 12.5.sp
                    )
                }
                OutlinedButton(
                    onClick = onExportApk,
                    modifier = Modifier.weight(1f).height(48.dp),
                    shape = RoundedCornerShape(28.dp)
                ) {
                    Text(
                        stringResource(R.string.widget_export_apk),
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.Normal,
                        fontSize = 12.5.sp
                    )
                }
            }
            Spacer(Modifier.height(6.dp))
            Text(stringResource(R.string.widget_uninstall_first), color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp)
        }
    }
}

/**
 * Error card with a dismiss button.
 */
@Composable
internal fun ErrorCard(message: String, onDismiss: () -> Unit) {
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Text(stringResource(R.string.widget_error_title), color = redColor(), fontWeight = FontWeight.Normal, fontSize = 12.sp)
            Spacer(Modifier.height(4.dp))
            Text(message, color = MaterialTheme.colorScheme.onSurface, fontSize = 12.sp)
            TextButton(onClick = onDismiss, modifier = Modifier.align(Alignment.End)) {
                Text(stringResource(R.string.widget_dismiss), color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
            }
        }
    }
}


/**
 * Unified before/after diff view for a planned patch: removed lines
 * (before only) are tinted red, added lines (after only) green, and
 * unchanged context lines stay dim. Backed by the pure
 * [patchDiffLines] LCS diff.
 */
@Composable
fun BeforeAfterDiff(before: String, after: String, modifier: Modifier = Modifier) {
    val scheme = MaterialTheme.colorScheme
    val lines = patchDiffLines(before, after)
    if (lines.isEmpty()) return
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(scheme.surfaceVariant.copy(alpha = 0.5f))
            .padding(vertical = 6.dp)
    ) {
        lines.forEach { line ->
            val (prefix, bg, fg) = when (line.kind) {
                PatchDiffLineKind.ADDED ->
                    Triple("+", greenColor().copy(alpha = 0.16f), scheme.onSurface)
                PatchDiffLineKind.REMOVED ->
                    Triple("−", redColor().copy(alpha = 0.16f), scheme.onSurface)
                PatchDiffLineKind.UNCHANGED ->
                    Triple(" ", Color.Transparent, scheme.onSurfaceVariant)
            }
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(bg)
                    .padding(horizontal = 8.dp, vertical = 2.dp)
            ) {
                Text(
                    stringResource(R.string.widget_diff_line, prefix, line.text),
                    color = fg,
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 10.sp
                )
            }
        }
    }
}