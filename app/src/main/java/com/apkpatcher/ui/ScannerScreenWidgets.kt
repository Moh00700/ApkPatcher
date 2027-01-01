package com.apkpatcher.ui
import com.apkpatcher.ui.theme.JetBrainsMonoFontFamily

import com.apkpatcher.R

import androidx.compose.ui.res.stringResource

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.foundation.selection.selectable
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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import android.content.ClipData
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.toClipEntry
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.role

import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.analyzer.EngineWorkflow

/**
 * Trailing clear (close icon) control for search fields. Returns null when the field
 * is empty, so OutlinedTextField shows no trailing icon until text is typed.
 */
@Composable
internal fun searchClearIcon(query: String, onClear: () -> Unit): (@Composable () -> Unit)? {
    if (query.isEmpty()) return null
    return {
        val clearSearchCd = stringResource(R.string.widget_clear_search_cd)
        Box(
            modifier = Modifier
                .size(48.dp)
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
            .heightIn(min = 48.dp)
            .clip(RoundedCornerShape(50.dp))
            .background(if (active) color.copy(alpha = 0.22f) else MaterialTheme.colorScheme.surfaceVariant)
            .selectable(
                selected = active,
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                role = Role.Tab
            ) { onClick() }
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
            .heightIn(min = 48.dp)
            .selectable(
                selected = allSelected,
                enabled = enabled,
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                role = Role.Tab
            ) { onClick() }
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
 * Side-by-side before/after diff view for a planned patch: removed lines
 * (before only) are tinted red, added lines (after only) green, and
 * unchanged context lines stay dim. Both panes share one horizontal and
 * one vertical scroll state (synchronized scrolling), line numbers are
 * shown in a fixed gutter, and [language] drives syntax highlighting.
 * Backed by the pure [patchDiffLines] LCS diff.
 */
@Composable
fun BeforeAfterDiff(
    before: String,
    after: String,
    modifier: Modifier = Modifier,
    language: DiffLanguage = DiffLanguage.SMALI
) {
    val scheme = MaterialTheme.colorScheme
    val lines = remember(before, after) { patchDiffLines(before, after) }
    if (lines.isEmpty()) return
    val context = LocalContext.current
    val clipboard = LocalClipboard.current
    val clipboardScope = rememberCoroutineScope()
    val hState = rememberScrollState()
    val vState = rememberScrollState()
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(scheme.surfaceVariant.copy(alpha = 0.5f))
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 8.dp, vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                stringResource(R.string.widget_diff_title),
                color = scheme.onSurfaceVariant,
                fontWeight = FontWeight.SemiBold,
                fontSize = 10.5.sp
            )
            Spacer(Modifier.weight(1f))
            TextButton(onClick = {
                val unified = lines.joinToString("\n") { line ->
                    when (line.kind) {
                        PatchDiffLineKind.ADDED -> "+ ${line.text}"
                        PatchDiffLineKind.REMOVED -> "- ${line.text}"
                        PatchDiffLineKind.UNCHANGED -> "  ${line.text}"
                    }
                }
                val copyText = "BEFORE:\n$before\n\nAFTER:\n$after\n\nDIFF:\n$unified"
                clipboardScope.launch {
                    clipboard.setClipEntry(
                        ClipData.newPlainText("ApkPatcher diff", copyText).toClipEntry()
                    )
                }
                Toast.makeText(
                    context,
                    context.getString(R.string.widget_diff_copied),
                    Toast.LENGTH_SHORT
                ).show()
            }) {
                Text(
                    stringResource(R.string.widget_diff_copy),
                    color = scheme.primary,
                    fontSize = 10.5.sp
                )
            }
        }
        Box(
            Modifier
                .fillMaxWidth()
                .heightIn(max = 280.dp)
                .verticalScroll(vState)
        ) {
            Row(Modifier.padding(bottom = 6.dp)) {
                DiffPane(
                    title = stringResource(R.string.widget_diff_before),
                    lines = lines,
                    side = DiffSide.BEFORE,
                    language = language,
                    hState = hState,
                    modifier = Modifier.weight(1f)
                )
                Box(
                    Modifier
                        .width(1.dp)
                        .fillMaxHeight()
                        .background(scheme.outlineVariant.copy(alpha = 0.6f))
                )
                DiffPane(
                    title = stringResource(R.string.widget_diff_after),
                    lines = lines,
                    side = DiffSide.AFTER,
                    language = language,
                    hState = hState,
                    modifier = Modifier.weight(1f)
                )
            }
        }
    }
}

private enum class DiffSide { BEFORE, AFTER }

@Composable
private fun DiffPane(
    title: String,
    lines: List<PatchDiffLine>,
    side: DiffSide,
    language: DiffLanguage,
    hState: ScrollState,
    modifier: Modifier = Modifier
) {
    val scheme = MaterialTheme.colorScheme
    val numberWidth = lines.size.toString().length
    Column(modifier) {
        Text(
            title,
            color = scheme.onSurfaceVariant,
            fontWeight = FontWeight.SemiBold,
            fontSize = 10.sp,
            modifier = Modifier.padding(start = 8.dp, top = 2.dp, bottom = 2.dp)
        )
        Row {
            // Fixed line-number gutter (does not scroll horizontally).
            Column(Modifier.padding(top = 2.dp)) {
                lines.forEachIndexed { index, _ ->
                    Text(
                        (index + 1).toString().padStart(numberWidth, ' '),
                        color = scheme.onSurfaceVariant.copy(alpha = 0.55f),
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 9.sp,
                        lineHeight = 14.sp,
                        textAlign = TextAlign.End,
                        modifier = Modifier
                            .widthIn(min = 24.dp)
                            .padding(horizontal = 4.dp, vertical = 2.dp)
                    )
                }
            }
            Box(Modifier.horizontalScroll(hState)) {
                Column {
                    lines.forEach { line ->
                        val visible = (side == DiffSide.BEFORE &&
                            line.kind != PatchDiffLineKind.ADDED) ||
                            (side == DiffSide.AFTER &&
                                line.kind != PatchDiffLineKind.REMOVED)
                        val bg = if (!visible) {
                            Color.Transparent
                        } else {
                            when (line.kind) {
                                PatchDiffLineKind.ADDED -> greenColor().copy(alpha = 0.16f)
                                PatchDiffLineKind.REMOVED -> redColor().copy(alpha = 0.16f)
                                PatchDiffLineKind.UNCHANGED -> Color.Transparent
                            }
                        }
                        Box(
                            modifier = Modifier
                                .background(bg)
                                .padding(horizontal = 6.dp, vertical = 2.dp)
                        ) {
                            if (visible) {
                                Text(
                                    text = highlightedCodeLine(line.text, language),
                                    color = when (line.kind) {
                                        PatchDiffLineKind.UNCHANGED ->
                                            scheme.onSurfaceVariant
                                        else -> scheme.onSurface
                                    },
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 10.sp,
                                    lineHeight = 14.sp,
                                    maxLines = 1
                                )
                            } else {
                                Text(
                                    " ",
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 10.sp,
                                    lineHeight = 14.sp,
                                    maxLines = 1
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

private val SMALI_TOKEN_REGEX = Regex(
    """(//.*$)|("(?:\\.|[^"\\])*")|\b([vp]\d+)\b|\b(0x[0-9a-fA-F]+)\b|(L[A-Za-z0-9_/$]*;?)|(:[A-Za-z0-9_]+)"""
)
private val JS_TOKEN_REGEX = Regex(
    """(//.*$)|("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)|\b(function|return|if|else|for|while|do|const|let|var|new|typeof|instanceof|in|of|true|false|null|undefined|this|switch|case|break|continue|try|catch|throw|async|await|yield|class|extends|super|import|export|from)\b|\b(\d[\d_]*)\b"""
)
private val LUA_TOKEN_REGEX = Regex(
    """(--.*$)|("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|\b(local|function|return|if|then|else|elseif|end|for|while|do|nil|true|false|and|or|not|in|break|repeat|until|goto)\b|\b(\d[\d_]*)\b"""
)
private val IL_TOKEN_REGEX = Regex(
    """(//.*$)|("(?:\\.|[^"\\])*")|\b(0x[0-9a-fA-F]+)\b|\b(-?\d[\d_]*)\b"""
)

/**
 * Lightweight token highlighting for diff listings. Group positions in
 * each regex map to roles: 1 = comment, 2 = string, 3 = keyword/register,
 * 4 = number, 5 = type, 6 = label. The leading opcode word (smali
 * mnemonics, IL opcodes) is colored separately from the first token.
 */
@Composable
private fun highlightedCodeLine(
    text: String,
    language: DiffLanguage
): AnnotatedString {
    val scheme = MaterialTheme.colorScheme
    val keywordStyle = SpanStyle(color = scheme.primary, fontWeight = FontWeight.SemiBold)
    val stringStyle = SpanStyle(color = greenColor())
    val numberStyle = SpanStyle(color = scheme.tertiary)
    val commentStyle = SpanStyle(color = scheme.onSurfaceVariant, fontStyle = FontStyle.Italic)
    val registerStyle = SpanStyle(color = scheme.onSurfaceVariant)
    val typeStyle = SpanStyle(color = scheme.tertiary)

    val regex = when (language) {
        DiffLanguage.SMALI -> SMALI_TOKEN_REGEX
        DiffLanguage.JAVASCRIPT -> JS_TOKEN_REGEX
        DiffLanguage.LUA -> LUA_TOKEN_REGEX
        DiffLanguage.IL -> IL_TOKEN_REGEX
    }
    return buildAnnotatedString {
        append(text)
        // Leading opcode/mnemonic word for smali + IL listings.
        if (language == DiffLanguage.SMALI || language == DiffLanguage.IL) {
            val trimmed = text.trimStart()
            val start = text.length - trimmed.length
            val firstToken = trimmed.takeWhile { !it.isWhitespace() }
            if (firstToken.isNotEmpty() && !firstToken.startsWith(":") &&
                !firstToken.startsWith("//") && !firstToken.startsWith("\"") &&
                !firstToken.startsWith("L") && !firstToken.matches(Regex("[vp]\\d+"))
            ) {
                addStyle(keywordStyle, start, start + firstToken.length)
            }
        }
        for (match in regex.findAll(text)) {
            val groups = match.groupValues
            fun styleFor(groupIndex: Int): SpanStyle? = when {
                groupIndex == 1 -> commentStyle
                groupIndex == 2 -> stringStyle
                groupIndex == 3 && language == DiffLanguage.SMALI -> registerStyle
                groupIndex == 3 -> keywordStyle
                groupIndex == 4 -> numberStyle
                groupIndex == 5 -> typeStyle
                groupIndex == 6 -> numberStyle
                else -> null
            }
            for (groupIndex in 1..groups.lastIndex) {
                val value = groups[groupIndex]
                if (value.isEmpty()) continue
                val style = styleFor(groupIndex) ?: continue
                val range = match.groups[groupIndex]?.range ?: continue
                // Don't recolor the leading opcode already handled above in
                // smali/il when a regex group covers it (number at pos 0).
                addStyle(style, range.first, range.last + 1)
            }
            // A comment consumes the rest of the line.
            if (groups[1].isNotEmpty()) break
        }
        // UNCHANGED context stays dim: the plain text is already drawn in
        // onSurfaceVariant by DiffPane, and token spans on top keep the
        // structural cues without lifting the dim.
    }
}

/**
 * Shared card shell: the 24dp rounded shape, hairline outline and
 * surface container repeated across every tab. Prefer this over
 * hand-rolling the same OutlinedCard incantation at call sites.
 */
@Composable
internal fun AppCard(
    modifier: Modifier = Modifier,
    borderColor: Color? = null,
    containerColor: Color? = null,
    content: @Composable () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    OutlinedCard(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(AppRadii.Card),
        border = BorderStroke(1.dp, borderColor ?: scheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(
            containerColor = containerColor ?: scheme.surface
        )
    ) {
        content()
    }
}

/**
 * Shared expandable-card section: a 48dp header row (title slot, optional
 * trailing slot such as counts, rotating chevron) with button semantics
 * and expanded/collapsed state description, plus the expanded content.
 * Replaces copy-pasted header rows in Result/Tamper/Report cards.
 */
@Composable
internal fun ExpandableCard(
    expanded: Boolean,
    onToggle: () -> Unit,
    chevronColor: Color,
    modifier: Modifier = Modifier,
    trailing: @Composable () -> Unit = {},
    title: @Composable () -> Unit,
    content: @Composable () -> Unit
) {
    val stateDesc = stringResource(
        if (expanded) R.string.a11y_expanded else R.string.a11y_collapsed
    )
    Column(modifier) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .semantics {
                    role = Role.Button
                    stateDescription = stateDesc
                }
                .clickable { onToggle() },
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(Modifier.weight(1f)) { title() }
            trailing()
            Spacer(Modifier.width(8.dp))
            ExpandCollapseIcon(
                expanded = expanded,
                color = chevronColor,
                modifier = Modifier.size(16.dp)
            )
        }
        if (expanded) content()
    }
}

/** Shared primary pill button (28dp corners, 50dp min height). */
@Composable
internal fun AppPrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true
) {
    val scheme = MaterialTheme.colorScheme
    val pressSource = remember { MutableInteractionSource() }
    val pressed by pressSource.collectIsPressedAsState()
    val corner by animateDpAsState(
        targetValue = if (pressed) AppRadii.Medium else AppRadii.Dialog,
        animationSpec = rememberAppSpring(),
        label = "primaryButtonCorner"
    )
    Button(
        onClick = onClick,
        enabled = enabled,
        interactionSource = pressSource,
        modifier = modifier.fillMaxWidth().heightIn(min = 50.dp),
        shape = RoundedCornerShape(corner),
        colors = ButtonDefaults.buttonColors(
            containerColor = scheme.primary,
            contentColor = scheme.onPrimary
        )
    ) {
        Text(text, fontSize = 14.sp)
    }
}
