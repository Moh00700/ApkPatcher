package com.apkpatcher.ui
import com.apkpatcher.ui.theme.JetBrainsMonoFontFamily
import com.apkpatcher.ui.theme.SpaceGroteskFontFamily
import com.apkpatcher.ui.theme.paletteFor
import com.apkpatcher.ui.theme.paletteBackgroundBrush

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import android.content.Intent
import android.content.ClipData
import androidx.core.net.toUri
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.toClipEntry
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.launch
import com.apkpatcher.R
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.decodeAppIcon
import com.apkpatcher.data.local.ScanRecord
import com.apkpatcher.util.AppJson
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale
import kotlin.math.roundToInt

@Composable
fun HistoryContent(
    records: List<ScanRecord>,
    onOpen: (ScanRecord) -> Unit,
    onRescan: (ScanRecord) -> Unit = {},
    onDelete: (Long) -> Unit,
    onClear: () -> Unit,
    onCompareRecord: (ScanRecord) -> Unit = {},
    onImportApk: () -> Unit = {}
) {
    val scheme = MaterialTheme.colorScheme
    var showClearConfirm by remember { mutableStateOf(false) }
    var query by rememberSaveable { mutableStateOf("") }
    var compareBaselineId by remember { mutableStateOf<Long?>(null) }
    var diffPair by remember { mutableStateOf<Pair<ScanRecord, ScanRecord>?>(null) }
    var outcomeFilter by remember { mutableStateOf(HistoryOutcomeFilter.ALL) }
    // Memoized: recomputed on every recomposition (e.g. scan timer ticks
    // reaching this tab) without these keys.
    val visibleRecords = remember(records, query, outcomeFilter) {
        records.filter {
            historyRecordMatches(it, query) && historyRecordMatchesOutcome(it, outcomeFilter)
        }
    }

    fun parsedFindings(rec: ScanRecord): List<AnalysisResult> =
        AppJson.decodeOrNull<List<AnalysisResult>>(rec.findingsJson) ?: emptyList()

    // Diff (incl. JSON parsing of both records' findings) only when the
    // selected pair changes, not on every recomposition while shown.
    val historyDiff = remember(diffPair) {
        diffPair?.let { (before, after) ->
            diffFindings(parsedFindings(before), parsedFindings(after))
        }
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 8.dp)
    ) {
        OutlinedCard(
            modifier = Modifier.fillMaxWidth().weight(1f),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
        ) {
            Column(Modifier.fillMaxSize().padding(16.dp)) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            stringResource(R.string.history_title),
                            modifier = Modifier.semantics { heading() },
                            color = scheme.onSurface,
                            fontWeight = FontWeight.Bold,
                            fontSize = 20.sp,
                            letterSpacing = 0.2.sp
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            stringResource(R.string.history_subtitle_saved, records.size),
                            color = scheme.onSurfaceVariant,
                            fontSize = 11.5.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    if (records.isNotEmpty()) {
                        TextButton(onClick = { showClearConfirm = true }) {
                            Text(stringResource(R.string.action_clear_all), color = redColor(), fontWeight = FontWeight.Normal, fontSize = 11.5.sp)
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))
                if (records.isNotEmpty()) {
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        modifier = Modifier.fillMaxWidth(),
                        placeholder = { Text(stringResource(R.string.search_label_package_file), fontSize = 12.sp) },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp)
                    )
                    Spacer(Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        for ((filter, label) in listOf(
                            HistoryOutcomeFilter.ALL to "All",
                            HistoryOutcomeFilter.PATCHABLE to "Patchable",
                            HistoryOutcomeFilter.ROOT_GATES to "Root gates"
                        )) {
                            val selectedFilter = outcomeFilter == filter
                            TextButton(onClick = { outcomeFilter = filter }) {
                                Text(
                                    label,
                                    color = if (selectedFilter) scheme.primary else scheme.onSurfaceVariant,
                                    fontWeight = if (selectedFilter) FontWeight.Bold else FontWeight.Medium,
                                    fontSize = 12.sp
                                )
                            }
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                }

                if (records.isEmpty()) {
                    Column(
                        modifier = Modifier.fillMaxWidth().weight(1f),
                        verticalArrangement = Arrangement.Center,
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        ClockIcon(color = scheme.primary, modifier = Modifier.size(40.dp))
                        Spacer(Modifier.height(10.dp))
                        Text(
                            stringResource(R.string.history_empty_title),
                            color = scheme.onSurface,
                            fontWeight = FontWeight.Bold,
                            fontSize = 15.sp
                        )
                        Spacer(Modifier.height(5.dp))
                        Text(
                            stringResource(R.string.history_empty_body),
                            color = scheme.onSurfaceVariant,
                            fontSize = 12.sp,
                            lineHeight = 17.sp,
                            textAlign = TextAlign.Center
                        )
                        Spacer(Modifier.height(14.dp))
                        AppPrimaryButton(
                            text = stringResource(R.string.choose_apk_or_bundle),
                            onClick = onImportApk,
                            modifier = Modifier.fillMaxWidth(0.8f)
                        )
                    }
                } else {
                    LazyColumn(
                        modifier = Modifier.fillMaxWidth().weight(1f),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        if (visibleRecords.isEmpty()) {
                            item {
                                Text(
                                    stringResource(R.string.history_no_match, query),
                                    color = scheme.onSurfaceVariant,
                                    fontSize = 12.sp,
                                    modifier = Modifier.fillMaxWidth().padding(vertical = 16.dp),
                                    textAlign = TextAlign.Center
                                )
                            }
                        }
                        items(visibleRecords, key = { it.id }) { rec ->
                            HistoryRow(
                                modifier = Modifier.animateItem(),
                                rec = rec,
                                onOpen = { onOpen(rec) },
                                onRescan = { onRescan(rec) },
                                onDelete = { onDelete(rec.id) },
                                isCompareBaseline = compareBaselineId == rec.id,
                                onDiffCurrent = { onCompareRecord(rec) },
                                onToggleCompare = {
                                    val baselineId = compareBaselineId
                                    when {
                                        baselineId == null -> compareBaselineId = rec.id
                                        baselineId == rec.id -> compareBaselineId = null
                                        else -> {
                                            val baseline = records.firstOrNull { it.id == baselineId }
                                            compareBaselineId = null
                                            if (baseline != null) diffPair = baseline to rec
                                        }
                                    }
                                }
                            )
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(6.dp))
    }

    if (showClearConfirm) {
        AlertDialog(
            onDismissRequest = { showClearConfirm = false },
            shape = RoundedCornerShape(24.dp),
            title = { Text(stringResource(R.string.history_clear_title)) },
            text = {
                Text(stringResource(R.string.history_clear_body))
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showClearConfirm = false
                        onClear()
                    }
                ) {
                    Text(stringResource(R.string.action_clear_all), color = redColor(), fontWeight = FontWeight.Normal)
                }
            },
            dismissButton = {
                TextButton(onClick = { showClearConfirm = false }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }

    diffPair?.let { (before, after) ->
        val diff = requireNotNull(historyDiff) { "diff not computed for the selected pair" }
        AlertDialog(
            onDismissRequest = { diffPair = null },
            shape = RoundedCornerShape(24.dp),
            title = {
                Text(
                    stringResource(
                        R.string.diff_title_from_to,
                        before.appLabel ?: before.fileName,
                        after.appLabel ?: after.fileName
                    )
                )
            },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 420.dp)
                        .verticalScroll(rememberScrollState())
                ) {
                    Text(
                        stringResource(R.string.diff_counts, diff.added.size, diff.removed.size, diff.changed.size),
                        color = scheme.onSurface,
                        fontWeight = FontWeight.Normal,
                        fontSize = 12.5.sp
                    )
                    Spacer(Modifier.height(10.dp))
                    DiffSection("Added", greenColor(), diff.added.map { it.location })
                    DiffSection("Removed", redColor(), diff.removed.map { it.location })
                    DiffSection(
                        "Changed",
                        goldColor(),
                        diff.changed.map { (old, new) ->
                            "${new.location}: ${old.confidence}%/${old.type} → ${new.confidence}%/${new.type}"
                        }
                    )
                    if (diff.added.isEmpty() && diff.removed.isEmpty() && diff.changed.isEmpty()) {
                        Text(
                            stringResource(R.string.diff_no_differences),
                            color = scheme.onSurfaceVariant,
                            fontSize = 12.sp
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { diffPair = null }) { Text(stringResource(R.string.close)) }
            }
        )
    }
}

@Composable
fun ScanDiffDialog(title: String, diff: HistoryDiff, onDismiss: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    AlertDialog(
        onDismissRequest = onDismiss,
        shape = RoundedCornerShape(24.dp),
        title = { Text(stringResource(R.string.diff_title_named, title)) },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 420.dp)
                    .verticalScroll(rememberScrollState())
            ) {
                Text(
                    stringResource(R.string.diff_counts, diff.added.size, diff.removed.size, diff.changed.size),
                    color = scheme.onSurface,
                    fontWeight = FontWeight.Normal,
                    fontSize = 12.5.sp
                )
                Spacer(Modifier.height(10.dp))
                DiffSection("Added", greenColor(), diff.added.map { it.location })
                DiffSection("Removed", redColor(), diff.removed.map { it.location })
                DiffSection(
                    "Changed",
                    goldColor(),
                    diff.changed.map { (old, new) ->
                        "${new.location}: ${old.confidence}%/${old.type} → ${new.confidence}%/${new.type}"
                    }
                )
                if (diff.added.isEmpty() && diff.removed.isEmpty() && diff.changed.isEmpty()) {
                    Text(
                        stringResource(R.string.diff_no_differences),
                        color = scheme.onSurfaceVariant,
                        fontSize = 12.sp
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.close)) }
        }
    )
}

@Composable
private fun DiffSection(title: String, color: Color, lines: List<String>) {
    if (lines.isEmpty()) return
    Text(title, color = color, fontWeight = FontWeight.Normal, fontSize = 11.sp, letterSpacing = 0.5.sp)
    Spacer(Modifier.height(4.dp))
    lines.forEach { line ->
        Box(
            Modifier
                .fillMaxWidth()
                .padding(bottom = 4.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(color.copy(alpha = 0.10f))
                .padding(horizontal = 8.dp, vertical = 5.dp)
        ) {
            Text(
                line,
                color = MaterialTheme.colorScheme.onSurface,
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 10.5.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
    Spacer(Modifier.height(8.dp))
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun HistoryRow(
    modifier: Modifier = Modifier,
    rec: ScanRecord,
    onOpen: () -> Unit,
    onRescan: () -> Unit,
    onDelete: () -> Unit,
    isCompareBaseline: Boolean = false,
    onDiffCurrent: () -> Unit = {},
    onToggleCompare: () -> Unit = {}
) {
    OutlinedCard(
        modifier = modifier.fillMaxWidth().clip(RoundedCornerShape(24.dp)).clickable(onClick = onOpen),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Column {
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
                        .clip(RoundedCornerShape(12.dp)),
                    contentScale = ContentScale.Crop
                )
            } else {
                Box(
                    modifier = Modifier
                        .size(36.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        (rec.appLabel ?: rec.fileName).take(1).uppercase(Locale.getDefault()),
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.Medium,
                        fontSize = 14.sp
                    )
                }
            }
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    rec.appLabel ?: rec.fileName,
                    color = MaterialTheme.colorScheme.onSurface,
                    fontWeight = FontWeight.Normal,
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
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 10.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(Modifier.height(2.dp))
                Text(
                    stringResource(R.string.history_record_meta, rec.findingCount, rec.patchableCount, formatTimestamp(rec.scannedAt)),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 10.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
            // FlowRow: actions wrap onto a second end-aligned line on
            // narrow phones (320-360dp) instead of clipping off-card.
            FlowRow(
                modifier = Modifier.fillMaxWidth().padding(start = 12.dp, end = 12.dp, bottom = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(2.dp, Alignment.End),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                TextButton(onClick = onDiffCurrent) {
                    Text(
                        stringResource(R.string.history_diff_vs_current),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Normal
                    )
                }
                TextButton(onClick = onToggleCompare) {
                    Text(
                        if (isCompareBaseline) "Selected" else "Compare",
                        color = if (isCompareBaseline) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Normal
                    )
                }
                val rescanCd = stringResource(R.string.history_rescan_cd)
                val deleteCd = stringResource(R.string.history_delete_cd)
                if (!rec.sourceUri.isNullOrBlank()) {
                    TextButton(
                        onClick = onRescan,
                        modifier = Modifier.semantics { contentDescription = rescanCd }
                    ) {
                        RefreshIcon(color = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                    }
                }
                TextButton(
                    onClick = onDelete,
                    modifier = Modifier.semantics { contentDescription = deleteCd }
                ) {
                    CloseIcon(color = redColor(), modifier = Modifier.size(16.dp))
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsContent(
    autoSelectAll: Boolean,
    saveHistory: Boolean,
    learnPerPackage: Boolean = true,
    learnedPackageCount: Int = 0,
    batteryAwareParticles: Boolean = true,
    smoothMotion: Boolean = false,
    ambientTouchMode: AmbientTouchMode = AmbientTouchMode.GRAB,
    batteryLevelPercent: Int = 100,
    batteryCharging: Boolean = false,
    powerSaveMode: Boolean = false,
    hapticsEnabled: Boolean = true,
    confettiEnabled: Boolean = true,
    includeThirdParty: Boolean = false,
    appVersion: String,
    themeMode: ThemeMode = ThemeMode.CLASSIC,
    themeStyle: ThemeStyle = ThemeStyle.DARK,
    dynamicColor: Boolean = false,
    textSizePercent: Int = 100,
    onTextSizePercentChange: (Int) -> Unit = {},
    backgroundEffect: BackgroundEffect = BackgroundEffect.CONFETTI,
    particleSizeScale: Float = 1f,
    particleGlowScale: Float = 1f,
    onThemeModeChange: (ThemeMode) -> Unit = {},
    onThemeStyleChange: (ThemeStyle) -> Unit = {},
    onDynamicColorChange: (Boolean) -> Unit = {},
    onBackgroundEffectChange: (BackgroundEffect) -> Unit = {},
    onParticleSizeChange: (Float) -> Unit = {},
    onParticleGlowChange: (Float) -> Unit = {},
    onAutoSelectAllChange: (Boolean) -> Unit,
    onSaveHistoryChange: (Boolean) -> Unit,
    onLearnPerPackageChange: (Boolean) -> Unit = {},
    onClearPackageMemory: () -> Unit = {},
    onBatteryAwareParticlesChange: (Boolean) -> Unit = {},
    onSmoothMotionChange: (Boolean) -> Unit = {},
    onAmbientTouchModeChange: (AmbientTouchMode) -> Unit = {},
    onHapticsChange: (Boolean) -> Unit = {},
    onExportDiagnostics: (Boolean) -> Unit = {},
    onResetSettings: () -> Unit = {},
    checkUpdatesOnLaunch: Boolean = false,
    updateCheckStatus: String? = null,
    availableUpdateVersion: String? = null,
    onCheckUpdatesOnLaunchChange: (Boolean) -> Unit = {},
    onCheckUpdates: () -> Unit = {},
    onConfettiChange: (Boolean) -> Unit = {},
    onIncludeThirdPartyChange: (Boolean) -> Unit = {},
    onOpenInstallSettings: () -> Unit,
    cacheSizeLabel: String = "0 B",
    onClearCache: () -> Unit = {},
    keystoreFileName: String? = null,
    keystoreActive: Boolean = false,
    keystoreFingerprint: String? = null,
    onPickKeystoreFile: () -> Unit = {},
    onUnlockKeystore: (String) -> Unit = {},
    onClearKeystore: () -> Unit = {},
    onExportKeystore: (String) -> Unit = {},
    onGeneratePortableKey: (String) -> Unit = {}
) {
    val scheme = MaterialTheme.colorScheme
    val resolvedDark = when (themeStyle) {
        ThemeStyle.DARK -> true
        ThemeStyle.LIGHT -> false
        ThemeStyle.SYSTEM -> isSystemInDarkTheme()
    }
    val today = Calendar.getInstance()
    val glowApplies = resolvedBackgroundEffect(
        backgroundEffect,
        today.get(Calendar.MONTH),
        today.get(Calendar.DAY_OF_MONTH)
    ).usesGlow()
    val haptics = rememberAppHaptics(hapticsEnabled)
    var settingsQuery by rememberSaveable { mutableStateOf("") }
    var showResetConfirm by remember { mutableStateOf(false) }
    var redactDiagnostics by remember { mutableStateOf(true) }
    var keystorePassword by remember { mutableStateOf("") }
    var exportPassword by remember { mutableStateOf("") }
    var portablePassword by remember { mutableStateOf("") }
    var showCapabilityMatrix by remember { mutableStateOf(false) }
    var showClearCacheConfirm by remember { mutableStateOf(false) }
    var keystorePwVisible by remember { mutableStateOf(false) }
    var exportPwVisible by remember { mutableStateOf(false) }
    var portablePwVisible by remember { mutableStateOf(false) }
    var showWhatsNew by remember { mutableStateOf(false) }
    var showLicenses by remember { mutableStateOf(false) }
    var textSizeDraft by remember(textSizePercent) { mutableIntStateOf(textSizePercent) }
    // Drafts for the particle sliders: local state updates per drag tick,
    // DataStore persistence only on drag finish (like text size above).
    var particleSizeDraft by remember(particleSizeScale) { mutableFloatStateOf(particleSizeScale) }
    var particleGlowDraft by remember(particleGlowScale) { mutableFloatStateOf(particleGlowScale) }
    val listState = rememberLazyListState()
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboard.current
    val context = LocalContext.current
    fun sectionVisible(words: String): Boolean {
        val q = settingsQuery.trim().lowercase()
        return q.isEmpty() || words.split(' ').any { it.contains(q) }
    }
    LazyColumn(
        state = listState,
        modifier = Modifier
            .fillMaxSize()
            // Keep password/last fields visible above the keyboard.
            .imePadding()
            .padding(horizontal = 16.dp, vertical = 12.dp)
    ) {
        item {
        OutlinedTextField(
            value = settingsQuery,
            onValueChange = { settingsQuery = it },
            modifier = Modifier.fillMaxWidth(),
            placeholder = {
                Text(stringResource(R.string.settings_search_hint), color = scheme.onSurfaceVariant, fontSize = 12.sp)
            },
            singleLine = true,
            shape = RoundedCornerShape(14.dp),
            textStyle = MaterialTheme.typography.bodyMedium.copy(
                color = scheme.onSurface, fontSize = 12.5.sp
            ),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = scheme.primary,
                unfocusedBorderColor = scheme.outline.copy(alpha = 0.65f),
                cursorColor = scheme.primary,
                focusedContainerColor = scheme.surface,
                unfocusedContainerColor = scheme.surface
            )
        )
        if (settingsQuery.isBlank()) {
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                val targets = listOf(
                    R.string.settings_section_appearance to 0,
                    R.string.settings_section_particles to 1,
                    R.string.settings_section_preferences to 2,
                    R.string.settings_section_reference to 3,
                    R.string.settings_section_signing to 4,
                    R.string.settings_section_storage to 5,
                    R.string.settings_section_about to 6
                )
                targets.forEach { (labelRes, index) ->
                    Box(
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .clip(RoundedCornerShape(24.dp))
                            .background(scheme.surfaceVariant)
                            .semantics { role = Role.Button }
                            .clickable {
                                scope.launch { listState.animateScrollToItem(index) }
                            }
                            .padding(horizontal = 14.dp, vertical = 8.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            stringResource(labelRes),
                            color = scheme.onSurface,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 12.5.sp,
                            maxLines = 1
                        )
                    }
                }
            }
        }
        Spacer(Modifier.height(14.dp))
        if (sectionVisible("appearance theme style dark light system dynamic color wallpaper palette")) {
        SectionLabel("Appearance")
        Spacer(Modifier.height(10.dp))
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(18.dp)) {
                Text(
                    stringResource(R.string.settings_theme_title),
                    color = scheme.onSurface,
                    fontFamily = SpaceGroteskFontFamily,
                    fontWeight = FontWeight.Bold,
                    fontSize = 22.sp,
                    letterSpacing = (-0.01).em
                )
                Spacer(Modifier.height(3.dp))
                Text(
                    stringResource(R.string.settings_colour_theme, stringResource(themeMode.labelRes)),
                    color = scheme.onSurfaceVariant,
                    fontSize = 12.5.sp
                )
                Spacer(Modifier.height(14.dp))
                for (row in ThemeMode.entries.chunked(5)) {
                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        row.forEach { mode ->
                            ThemeDotChoice(
                                option = mode,
                                current = themeMode,
                                enabled = !dynamicColor,
                                onSelect = { mode -> haptics(AppHaptic.SELECT); onThemeModeChange(mode) },
                                modifier = Modifier.weight(1f)
                            )
                        }
                        if (row.size < 5) {
                            repeat(5 - row.size) { Spacer(Modifier.weight(1f)) }
                        }
                    }
                }
                // Style applies to every theme now (named themes derive
                // their opposite variant), so the chips always show.
                Spacer(Modifier.height(18.dp))
                Text(
                    stringResource(R.string.settings_style_title),
                    color = scheme.onSurface,
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.sp
                )
                Spacer(Modifier.height(3.dp))
                Text(
                    stringResource(R.string.settings_style_sub),
                    color = scheme.onSurfaceVariant,
                    fontSize = 12.sp,
                    lineHeight = 16.sp
                )
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    ThemeStyleChoice(
                        option = ThemeStyle.DARK,
                        current = themeStyle,
                        onSelect = { style -> haptics(AppHaptic.SELECT); onThemeStyleChange(style) },
                        modifier = Modifier.weight(1f)
                    )
                    ThemeStyleChoice(
                        option = ThemeStyle.LIGHT,
                        current = themeStyle,
                        onSelect = { style -> haptics(AppHaptic.SELECT); onThemeStyleChange(style) },
                        modifier = Modifier.weight(1f)
                    )
                    ThemeStyleChoice(
                        option = ThemeStyle.SYSTEM,
                        current = themeStyle,
                        onSelect = { style -> haptics(AppHaptic.SELECT); onThemeStyleChange(style) },
                        modifier = Modifier.weight(1f)
                    )
                }
                PreferenceDivider()
                PreferenceRow(
                    hapticsEnabled = hapticsEnabled,
                    title = stringResource(R.string.setting_dynamic_color),
                    subtitle = if (dynamicColor) {
                        stringResource(R.string.settings_dynamic_color_overrides)
                    } else {
                        stringResource(R.string.setting_dynamic_color_sub)
                    },
                    checked = dynamicColor,
                    onChange = onDynamicColorChange,
                    accent = scheme.primary
                ) { PaletteIcon(color = it, modifier = Modifier.size(22.dp)) }
                PreferenceDivider()
                Column(Modifier.fillMaxWidth()) {
                    Text(
                        stringResource(R.string.settings_text_size_sub),
                        color = scheme.onSurfaceVariant,
                        fontSize = 12.sp,
                        lineHeight = 16.sp
                    )
                    Spacer(Modifier.height(6.dp))
                    ParticleSliderRow(
                        title = stringResource(R.string.settings_text_size),
                        percent = textSizeDraft,
                        value = textSizeDraft.toFloat(),
                        valueRange = 80f..130f,
                        onValueChange = { textSizeDraft = it.roundToInt() },
                        onValueChangeFinished = { onTextSizePercentChange(textSizeDraft) }
                    )
                }
            }
        }

        }
        }
        item {
        Spacer(Modifier.height(18.dp))
        if (sectionVisible("particles confetti snow rain sakura leaves effect size glow background seasonal constellation network circuit hex aurora mesh smooth motion touch grab repulse push")) {
        SectionLabel("Particles")
        Spacer(Modifier.height(10.dp))
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                PreferenceRow(
                    hapticsEnabled = hapticsEnabled,
                    title = stringResource(R.string.setting_ambient_background),
                    subtitle = stringResource(R.string.setting_ambient_background_sub),
                    checked = confettiEnabled,
                    onChange = onConfettiChange,
                    accent = scheme.primary
                ) { SparklesIcon(color = it, modifier = Modifier.size(22.dp)) }
                if (confettiEnabled) {
                    PreferenceDivider()
                    PreferenceRow(
                        hapticsEnabled = hapticsEnabled,
                        title = stringResource(R.string.setting_smooth_motion),
                        subtitle = stringResource(R.string.setting_smooth_motion_sub),
                        checked = smoothMotion,
                        onChange = onSmoothMotionChange,
                        accent = scheme.primary
                    ) { RefreshIcon(color = it, modifier = Modifier.size(22.dp)) }
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 6.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            stringResource(R.string.settings_effect_title),
                            color = scheme.onSurface,
                            fontWeight = FontWeight.Medium,
                            fontSize = 13.sp
                        )
                        for (row in BackgroundEffect.entries.chunked(3)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                row.forEach { option ->
                                    EffectChoice(
                                        option = option,
                                        current = backgroundEffect,
                                        previewBrush = if (dynamicColor) {
                                            SolidColor(scheme.background)
                                        } else {
                                            paletteBackgroundBrush(themeMode, resolvedDark)
                                        },
                                        particleSizeScale = particleSizeScale,
                                        particleGlowScale = particleGlowScale,
                                        onSelect = { effect -> haptics(AppHaptic.SELECT); onBackgroundEffectChange(effect) },
                                        modifier = Modifier.weight(1f)
                                    )
                                }
                                if (row.size < 3) {
                                    repeat(3 - row.size) { Spacer(Modifier.weight(1f)) }
                                }
                            }
                        }
                        if (backgroundEffect == BackgroundEffect.SEASONAL) {
                            Text(
                                stringResource(R.string.settings_seasonal_note),
                                color = scheme.onSurfaceVariant,
                                fontSize = 12.sp,
                                lineHeight = 16.sp
                            )
                        }
                        ParticleSliderRow(
                            title = stringResource(R.string.settings_size_title),
                            percent = (particleSizeDraft * 100f).roundToInt(),
                            value = particleSizeDraft,
                            valueRange = 0.5f..2f,
                            onValueChange = { particleSizeDraft = it },
                            onValueChangeFinished = { onParticleSizeChange(particleSizeDraft) }
                        )
                        if (glowApplies) {
                            ParticleSliderRow(
                                title = stringResource(R.string.settings_glow_title),
                                percent = (particleGlowDraft * 100f).roundToInt(),
                                value = particleGlowDraft,
                                valueRange = 0f..2f,
                                onValueChange = { particleGlowDraft = it },
                                onValueChangeFinished = { onParticleGlowChange(particleGlowDraft) }
                            )
                        } else {
                            Text(
                                stringResource(R.string.settings_glow_hint),
                                color = scheme.onSurfaceVariant,
                                fontSize = 12.sp,
                                lineHeight = 16.sp
                            )
                        }
                        Text(
                            stringResource(R.string.setting_touch_mode_title),
                            color = scheme.onSurface,
                            fontWeight = FontWeight.Medium,
                            fontSize = 13.sp
                        )
                        Text(
                            stringResource(R.string.setting_touch_mode_sub),
                            color = scheme.onSurfaceVariant,
                            fontSize = 12.sp,
                            lineHeight = 16.sp
                        )
                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            for (mode in AmbientTouchMode.entries) {
                                FilterChipBox(
                                    label = stringResource(mode.labelRes),
                                    color = scheme.primary,
                                    active = mode == ambientTouchMode,
                                    onClick = {
                                        haptics(AppHaptic.SELECT)
                                        onAmbientTouchModeChange(mode)
                                    }
                                )
                            }
                        }
                    }
                }
            }
        }

        }
        }
        item {
        Spacer(Modifier.height(18.dp))
        if (sectionVisible("preferences detection third party auto-select history learn package haptics battery diagnostics install permission spoof reset defaults")) {
        SectionLabel("Preferences")
        Spacer(Modifier.height(10.dp))
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                PreferenceRow(
                    hapticsEnabled = hapticsEnabled,
                    title = stringResource(R.string.setting_include_third_party),
                    subtitle = stringResource(R.string.setting_include_third_party_sub),
                    checked = includeThirdParty,
                    onChange = onIncludeThirdPartyChange,
                    accent = scheme.primary
                ) { SearchIcon(color = it, modifier = Modifier.size(22.dp)) }
                PreferenceDivider()
                PreferenceRow(
                    hapticsEnabled = hapticsEnabled,
                    title = stringResource(R.string.setting_auto_select),
                    subtitle = stringResource(R.string.setting_auto_select_sub),
                    checked = autoSelectAll,
                    onChange = onAutoSelectAllChange,
                    accent = scheme.primary
                ) { ListCheckIcon(color = it, modifier = Modifier.size(22.dp)) }
                PreferenceDivider()
                PreferenceRow(
                    hapticsEnabled = hapticsEnabled,
                    title = stringResource(R.string.setting_save_history),
                    subtitle = stringResource(R.string.setting_save_history_sub),
                    checked = saveHistory,
                    onChange = onSaveHistoryChange,
                    accent = scheme.primary
                ) { ClockIcon(color = it, modifier = Modifier.size(22.dp)) }
                PreferenceDivider()
                PreferenceRow(
                    hapticsEnabled = hapticsEnabled,
                    title = stringResource(R.string.setting_learn_per_package),
                    subtitle = stringResource(R.string.setting_learn_per_package_sub),
                    checked = learnPerPackage,
                    onChange = onLearnPerPackageChange,
                    accent = scheme.primary
                ) { BookmarkIcon(color = it, modifier = Modifier.size(22.dp)) }
                if (learnedPackageCount > 0) {
                    PreferenceDivider()
                    PreferenceActionRow(
                        title = stringResource(R.string.setting_forget_learned),
                        subtitle = pluralStringResource(
                            R.plurals.setting_forget_learned_sub, learnedPackageCount, learnedPackageCount
                        ),
                        actionLabel = stringResource(R.string.action_clear),
                        onClick = onClearPackageMemory,
                        accent = scheme.primary
                    ) { TrashIcon(color = it, modifier = Modifier.size(22.dp)) }
                }
                PreferenceDivider()
                PreferenceRow(
                    hapticsEnabled = hapticsEnabled,
                    title = stringResource(R.string.setting_battery_aware_particles),
                    subtitle = batteryParticlesSubtitle(
                        batteryLevelPercent, batteryCharging, powerSaveMode
                    ),
                    checked = batteryAwareParticles,
                    onChange = onBatteryAwareParticlesChange,
                    accent = scheme.primary
                ) { BatteryIcon(color = it, modifier = Modifier.size(22.dp)) }
                PreferenceDivider()
                PreferenceRow(
                    hapticsEnabled = true,
                    title = stringResource(R.string.setting_haptics),
                    subtitle = stringResource(R.string.setting_haptics_sub),
                    checked = hapticsEnabled,
                    onChange = onHapticsChange,
                    accent = scheme.primary
                ) { VibrateIcon(color = it, modifier = Modifier.size(22.dp)) }
                PreferenceDivider()
                PreferenceRow(
                    hapticsEnabled = hapticsEnabled,
                    title = stringResource(R.string.setting_redact_diagnostics),
                    subtitle = stringResource(R.string.setting_redact_diagnostics_sub),
                    checked = redactDiagnostics,
                    onChange = { redactDiagnostics = it },
                    accent = scheme.primary
                ) { EyeOffIcon(color = it, modifier = Modifier.size(22.dp)) }
                PreferenceDivider()
                PreferenceActionRow(
                    title = stringResource(R.string.setting_export_diagnostics),
                    subtitle = stringResource(R.string.setting_export_diagnostics_sub),
                    actionLabel = stringResource(R.string.action_export),
                    onClick = {
                        haptics(AppHaptic.CONFIRM)
                        onExportDiagnostics(redactDiagnostics)
                    },
                    accent = scheme.primary
                ) { ExportIcon(color = it, modifier = Modifier.size(22.dp)) }
                PreferenceDivider()
                PreferenceRow(
                    hapticsEnabled = hapticsEnabled,
                    title = stringResource(R.string.setting_check_updates_launch),
                    subtitle = updateCheckStatus
                        ?: availableUpdateVersion?.let {
                            stringResource(R.string.setting_update_available_short, it)
                        }
                        ?: if (checkUpdatesOnLaunch) {
                            stringResource(R.string.setting_update_on)
                        } else {
                            stringResource(R.string.setting_update_off)
                        },
                    checked = checkUpdatesOnLaunch,
                    onChange = onCheckUpdatesOnLaunchChange,
                    accent = scheme.primary
                ) { RefreshIcon(color = it, modifier = Modifier.size(22.dp)) }
                PreferenceDivider()
                PreferenceActionRow(
                    title = stringResource(R.string.setting_check_updates_now),
                    subtitle = updateCheckStatus ?: stringResource(R.string.setting_check_updates_now_sub),
                    actionLabel = stringResource(R.string.action_check),
                    onClick = onCheckUpdates,
                    accent = scheme.primary
                ) { DownloadIcon(color = it, modifier = Modifier.size(22.dp)) }
                PreferenceDivider()
                PreferenceActionRow(
                    title = stringResource(R.string.setting_install_permission),
                    subtitle = stringResource(R.string.setting_install_permission_sub),
                    actionLabel = stringResource(R.string.action_open),
                    onClick = onOpenInstallSettings,
                    accent = scheme.primary
                ) { KeyIcon(color = it, modifier = Modifier.size(22.dp)) }
                PreferenceDivider()
                PreferenceActionRow(
                    title = stringResource(R.string.setting_reset_defaults),
                    subtitle = stringResource(R.string.setting_reset_defaults_sub),
                    actionLabel = stringResource(R.string.action_reset),
                    onClick = { showResetConfirm = true },
                    accent = scheme.primary
                ) { ResetIcon(color = it, modifier = Modifier.size(22.dp)) }
                if (showResetConfirm) {
                    AlertDialog(
                        onDismissRequest = { showResetConfirm = false },
                        containerColor = scheme.surfaceContainerHigh,
                        title = {
                            Text(
                                stringResource(R.string.settings_reset_title),
                                color = scheme.onSurface,
                                fontWeight = FontWeight.Medium
                            )
                        },
                        text = {
                            Text(
                                stringResource(R.string.settings_reset_body),
                                color = scheme.onSurfaceVariant,
                                fontSize = 13.sp
                            )
                        },
                        confirmButton = {
                            TextButton(onClick = {
                                haptics(AppHaptic.DESTRUCTIVE)
                                showResetConfirm = false
                                onResetSettings()
                            }) {
                                Text(
                                    stringResource(R.string.settings_reset_action),
                                    color = orangeColor(),
                                    fontWeight = FontWeight.Normal
                                )
                            }
                        },
                        dismissButton = {
                            TextButton(onClick = { showResetConfirm = false }) {
                                Text(
                                    stringResource(R.string.action_cancel),
                                    color = scheme.onSurfaceVariant,
                                    fontWeight = FontWeight.Normal
                                )
                            }
                        }
                    )
                }
            }
        }

        }
        }
        item {
        Spacer(Modifier.height(18.dp))
        if (sectionVisible("reference capability matrix engine about version")) {
        SectionLabel("Reference")
        Spacer(Modifier.height(10.dp))
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                PreferenceActionRow(
                    title = stringResource(R.string.setting_engine_matrix),
                    subtitle = stringResource(R.string.setting_engine_matrix_sub),
                    actionLabel = stringResource(R.string.action_view),
                    onClick = { showCapabilityMatrix = true },
                    accent = scheme.primary
                ) { GridIcon(color = it, modifier = Modifier.size(22.dp)) }
            }
        }
        if (showCapabilityMatrix) {
            CapabilityMatrixDialog(onDismiss = { showCapabilityMatrix = false })
        }

        }
        }
        item {
        Spacer(Modifier.height(18.dp))
        if (sectionVisible("signing keystore fingerprint backup p12 password")) {
        SectionLabel("Signing keystore")
        Spacer(Modifier.height(10.dp))
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(18.dp)) {
                Text(
                    stringResource(R.string.signing_title),
                    color = scheme.onSurface,
                    fontWeight = FontWeight.Bold,
                    fontSize = 17.sp
                )
                Spacer(Modifier.height(3.dp))
                Text(
                    when {
                        keystoreActive ->
                            "Using imported keystore${keystoreFileName?.let { " ($it)" } ?: ""} for patched APKs. " +
                                "The key is held only in memory until the app process ends."
                        keystoreFileName != null ->
                            "Saved keystore: $keystoreFileName. Enter its password to use it for signing patched APKs."
                        else ->
                            "Using the on-device Android Keystore key (created on first patch; survives app updates, lost on uninstall or data clear). Import a .p12/.pfx to sign patched APKs with your own stable key."
                    },
                    color = scheme.onSurfaceVariant,
                    fontSize = 12.5.sp,
                    lineHeight = 17.sp
                )
                if (keystoreFingerprint != null) {
                    Spacer(Modifier.height(8.dp))
                    Row(verticalAlignment = Alignment.Top) {
                        Text(
                            stringResource(
                                R.string.signing_fingerprint,
                                groupFingerprint(keystoreFingerprint)
                            ),
                            color = scheme.onSurfaceVariant,
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 11.sp,
                            lineHeight = 15.sp,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(onClick = {
                            scope.launch {
                                clipboard.setClipEntry(
                                    ClipData.newPlainText(context.getString(R.string.fingerprint_clip_label), keystoreFingerprint).toClipEntry()
                                )
                            }
                            haptics(AppHaptic.SELECT)
                        }) {
                            Text(stringResource(R.string.action_copy), fontSize = 12.sp)
                        }
                    }
                }
                if (keystoreFileName != null) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        stringResource(R.string.signing_backup_warning),
                        color = orangeColor(),
                        fontWeight = FontWeight.Normal,
                        fontSize = 12.sp,
                        lineHeight = 16.sp
                    )
                }
                Spacer(Modifier.height(12.dp))
                OutlinedTextField(
                    value = keystorePassword,
                    onValueChange = { keystorePassword = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text(stringResource(R.string.keystore_password_label), fontSize = 12.sp) },
                                        visualTransformation = if (keystorePwVisible) {
                        androidx.compose.ui.text.input.VisualTransformation.None
                    } else {
                        PasswordVisualTransformation()
                    },
                    trailingIcon = {
                        IconButton(onClick = { keystorePwVisible = !keystorePwVisible }) {
                            if (keystorePwVisible) {
                                EyeIcon(color = scheme.onSurfaceVariant, modifier = Modifier.size(20.dp))
                            } else {
                                EyeOffIcon(color = scheme.onSurfaceVariant, modifier = Modifier.size(20.dp))
                            }
                        }
                    },
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedContainerColor = scheme.surface,
                        unfocusedContainerColor = scheme.surface
                    ),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    shape = RoundedCornerShape(14.dp)
                )
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = onPickKeystoreFile,
                        modifier = Modifier.weight(1f).height(48.dp),
                        shape = RoundedCornerShape(28.dp)
                    ) {
                        Text(stringResource(R.string.keystore_pick), fontWeight = FontWeight.Normal, fontSize = 12.sp)
                    }
                    Button(
                        onClick = { onUnlockKeystore(keystorePassword) },
                        enabled = keystorePassword.isNotBlank(),
                        colors = ButtonDefaults.buttonColors(
                            disabledContainerColor = scheme.surfaceVariant,
                            disabledContentColor = scheme.onSurfaceVariant
                        ),
                        modifier = Modifier.weight(1f).height(48.dp),
                        shape = RoundedCornerShape(28.dp)
                    ) {
                        Text(stringResource(R.string.keystore_unlock), fontWeight = FontWeight.Normal, fontSize = 12.sp, maxLines = 1)
                    }
                }
                if (keystoreActive) {
                    Spacer(Modifier.height(4.dp))
                    TextButton(onClick = onClearKeystore) {
                        Text(stringResource(R.string.keystore_stop_using), fontSize = 12.sp)
                    }
                }
                Spacer(Modifier.height(12.dp))
                Text(
                    stringResource(R.string.keystore_backup_portable_title),
                    color = scheme.onSurface,
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.sp
                )
                Spacer(Modifier.height(3.dp))
                Text(
                    stringResource(R.string.keystore_device_key_note),
                    color = scheme.onSurfaceVariant,
                    fontSize = 12.5.sp,
                    lineHeight = 17.sp
                )
                if (keystoreActive) {
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = exportPassword,
                        onValueChange = { exportPassword = it },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        label = { Text(stringResource(R.string.keystore_export_password_label), fontSize = 12.sp) },
                                                visualTransformation = if (exportPwVisible) {
                            androidx.compose.ui.text.input.VisualTransformation.None
                        } else {
                            PasswordVisualTransformation()
                        },
                        trailingIcon = {
                            IconButton(onClick = { exportPwVisible = !exportPwVisible }) {
                                if (exportPwVisible) {
                                    EyeIcon(color = scheme.onSurfaceVariant, modifier = Modifier.size(20.dp))
                                } else {
                                    EyeOffIcon(color = scheme.onSurfaceVariant, modifier = Modifier.size(20.dp))
                                }
                            }
                        },
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedContainerColor = scheme.surface,
                            unfocusedContainerColor = scheme.surface
                        ),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        shape = RoundedCornerShape(14.dp)
                    )
                    Spacer(Modifier.height(8.dp))
                    OutlinedButton(
                        onClick = {
                            onExportKeystore(exportPassword)
                            exportPassword = ""
                        },
                        enabled = exportPassword.length >= 8,
                        colors = ButtonDefaults.outlinedButtonColors(
                            disabledContentColor = scheme.onSurfaceVariant
                        ),
                        modifier = Modifier.fillMaxWidth().height(48.dp),
                        shape = RoundedCornerShape(28.dp)
                    ) {
                        Text(stringResource(R.string.keystore_export_action), fontWeight = FontWeight.Normal, fontSize = 12.sp, maxLines = 1)
                    }
                }
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = portablePassword,
                    onValueChange = { portablePassword = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text(stringResource(R.string.keystore_portable_password_label), fontSize = 12.sp) },
                                        visualTransformation = if (portablePwVisible) {
                        androidx.compose.ui.text.input.VisualTransformation.None
                    } else {
                        PasswordVisualTransformation()
                    },
                    trailingIcon = {
                        IconButton(onClick = { portablePwVisible = !portablePwVisible }) {
                            if (portablePwVisible) {
                                EyeIcon(color = scheme.onSurfaceVariant, modifier = Modifier.size(20.dp))
                            } else {
                                EyeOffIcon(color = scheme.onSurfaceVariant, modifier = Modifier.size(20.dp))
                            }
                        }
                    },
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedContainerColor = scheme.surface,
                        unfocusedContainerColor = scheme.surface
                    ),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    shape = RoundedCornerShape(14.dp)
                )
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = {
                        onGeneratePortableKey(portablePassword)
                        portablePassword = ""
                    },
                    enabled = portablePassword.length >= 8,
                    colors = ButtonDefaults.outlinedButtonColors(
                        disabledContentColor = scheme.onSurfaceVariant
                    ),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                    shape = RoundedCornerShape(28.dp)
                ) {
                    Text(stringResource(R.string.keystore_create_portable), fontWeight = FontWeight.Normal, fontSize = 12.sp, maxLines = 1)
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    stringResource(R.string.keystore_portable_note),
                    color = scheme.onSurfaceVariant,
                    fontSize = 12.sp,
                    lineHeight = 16.sp
                )
            }
        }

        }
        }
        item {
        Spacer(Modifier.height(18.dp))
        if (sectionVisible("storage cache clear files")) {
        SectionLabel("Storage")
        Spacer(Modifier.height(10.dp))
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                PreferenceActionRow(
                    title = stringResource(R.string.settings_cache_title),
                    subtitle = stringResource(R.string.settings_cache_sub, cacheSizeLabel),
                    actionLabel = stringResource(R.string.action_clear),
                    onClick = { showClearCacheConfirm = true },
                    accent = scheme.primary
                ) { DatabaseIcon(color = it, modifier = Modifier.size(22.dp)) }
            }
        }
        if (showClearCacheConfirm) {
            AlertDialog(
                onDismissRequest = { showClearCacheConfirm = false },
                shape = RoundedCornerShape(24.dp),
                title = { Text(stringResource(R.string.settings_clear_cache_title)) },
                text = {
                    Text(
                        stringResource(R.string.settings_clear_cache_body)
                    )
                },
                confirmButton = {
                    TextButton(
                        onClick = {
                            showClearCacheConfirm = false
                            onClearCache()
                        }
                    ) {
                        Text(stringResource(R.string.action_clear_cache), color = redColor(), fontWeight = FontWeight.Normal)
                    }
                },
                dismissButton = {
                    TextButton(onClick = { showClearCacheConfirm = false }) {
                        Text(stringResource(R.string.action_cancel))
                    }
                }
            )
        }
        }
        }
        item {
        Spacer(Modifier.height(18.dp))
        if (sectionVisible("about version github licences whats new")) {
        SectionLabel("About")
        Spacer(Modifier.height(10.dp))
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(18.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        stringResource(R.string.app_name),
                        color = scheme.onSurface,
                        fontFamily = SpaceGroteskFontFamily,
                        fontWeight = FontWeight.Bold,
                        fontSize = 22.sp
                    )
                    Spacer(Modifier.width(10.dp))
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(20.dp))
                            .background(scheme.primary.copy(alpha = 0.15f))
                            .padding(horizontal = 10.dp, vertical = 3.dp)
                    ) {
                        Text(
                            appVersion,
                            color = scheme.primary,
                            fontFamily = JetBrainsMonoFontFamily,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 12.5.sp,
                            maxLines = 1
                        )
                    }
                }
                Spacer(Modifier.height(3.dp))
                Text(
                    stringResource(R.string.footer_local_only),
                    color = scheme.onSurfaceVariant,
                    fontSize = 12.5.sp,
                    lineHeight = 17.sp
                )
                Spacer(Modifier.height(10.dp))
                AboutRow(
                    title = stringResource(R.string.settings_about_whats_new_title),
                    subtitle = stringResource(R.string.settings_about_whats_new_sub),
                    onClick = { showWhatsNew = true }
                ) { SparklesIcon(color = it, modifier = Modifier.size(22.dp)) }
                PreferenceDivider()
                AboutRow(
                    title = stringResource(R.string.settings_about_licenses_title),
                    subtitle = stringResource(R.string.settings_about_licenses_sub),
                    onClick = { showLicenses = true }
                ) { ListCheckIcon(color = it, modifier = Modifier.size(22.dp)) }
                PreferenceDivider()
                AboutRow(
                    title = stringResource(R.string.settings_about_github_title),
                    subtitle = stringResource(R.string.settings_about_github_sub),
                    onClick = {
                        runCatching {
                            context.startActivity(
                                Intent(
                                    Intent.ACTION_VIEW,
                                    "https://github.com/Moh00700/ApkPatcher".toUri()
                                )
                            )
                        }
                    }
                ) { GlobeIcon(color = it, modifier = Modifier.size(22.dp)) }
            }
        }
        if (showWhatsNew) {
            AlertDialog(
                onDismissRequest = { showWhatsNew = false },
                containerColor = scheme.surfaceContainerHigh,
                title = {
                    Text(
                        stringResource(R.string.settings_about_whats_new_title),
                        color = scheme.onSurface
                    )
                },
                text = {
                    Text(
                        if (availableUpdateVersion != null) {
                            stringResource(R.string.settings_about_update_body, availableUpdateVersion)
                        } else {
                            stringResource(R.string.settings_about_up_to_date)
                        },
                        color = scheme.onSurfaceVariant,
                        fontSize = 13.sp,
                        lineHeight = 18.sp
                    )
                },
                confirmButton = {
                    TextButton(onClick = { showWhatsNew = false }) {
                        Text(stringResource(R.string.close), color = scheme.onSurfaceVariant)
                    }
                }
            )
        }
        if (showLicenses) {
            AlertDialog(
                onDismissRequest = { showLicenses = false },
                containerColor = scheme.surfaceContainerHigh,
                title = {
                    Text(
                        stringResource(R.string.settings_about_licenses_title),
                        color = scheme.onSurface
                    )
                },
                text = {
                    Box(Modifier.heightIn(max = 420.dp).verticalScroll(rememberScrollState())) {
                        Text(
                            stringResource(R.string.settings_licenses_body),
                            color = scheme.onSurfaceVariant,
                            fontSize = 12.sp,
                            lineHeight = 17.sp
                        )
                    }
                },
                confirmButton = {
                    TextButton(onClick = { showLicenses = false }) {
                        Text(stringResource(R.string.close), color = scheme.onSurfaceVariant)
                    }
                }
            )
        }
        }
        Spacer(Modifier.height(24.dp))
        }
    }
}

@Composable
private fun AboutRow(
    title: String,
    subtitle: String,
    onClick: () -> Unit,
    icon: @Composable (Color) -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .clip(RoundedCornerShape(14.dp))
            .clickable { onClick() }
            .padding(horizontal = 8.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(38.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(scheme.primary.copy(alpha = 0.12f)),
            contentAlignment = Alignment.Center
        ) {
            icon(scheme.primary)
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(title, color = scheme.onSurface, fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
            Spacer(Modifier.height(2.dp))
            Text(subtitle, color = scheme.onSurfaceVariant, fontSize = 12.5.sp, lineHeight = 16.sp)
        }
        Spacer(Modifier.width(8.dp))
        DisclosureIcon(color = scheme.onSurfaceVariant, modifier = Modifier.size(22.dp))
    }
}

private fun groupFingerprint(fingerprint: String): String {
    val parts = fingerprint.split(":").filter { it.isNotEmpty() }
    return if (parts.size > 1) {
        parts.chunked(8).joinToString("\n") { it.joinToString(":") }
    } else {
        fingerprint.chunked(23).joinToString("\n")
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
fun SplitPickerDialog(
    splits: List<com.apkpatcher.util.SplitChoice>,
    onToggleSplit: (String, Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val context = androidx.compose.ui.platform.LocalContext.current
    val included = splits.count { !it.excluded }
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = scheme.surfaceContainerHigh,
        title = { Text(stringResource(R.string.splits_choose_title), color = scheme.onSurface, fontWeight = FontWeight.Normal) },
        text = {
            Column {
                Text(
                    stringResource(R.string.splits_choose_body),
                    color = scheme.onSurfaceVariant,
                    fontSize = 12.5.sp,
                    lineHeight = 17.sp
                )
                Spacer(Modifier.height(10.dp))
                // Bounded, scrollable list: bundles with many ABI/language
                // splits must not push the dialog off-screen.
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 320.dp)
                        .verticalScroll(rememberScrollState())
                ) {
                splits.forEach { split ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                onToggleSplit(split.name, !split.excluded)
                            }
                            .padding(vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Checkbox(
                            checked = !split.excluded,
                            onCheckedChange = { checked ->
                                onToggleSplit(split.name, !checked)
                            }
                        )
                        Spacer(Modifier.width(8.dp))
                        Column(Modifier.weight(1f)) {
                            Text(
                                split.name,
                                color = scheme.onSurface,
                                fontWeight = FontWeight.Medium,
                                fontSize = 13.sp
                            )
                            Text(
                                android.text.format.Formatter.formatShortFileSize(
                                    context, split.sizeBytes
                                ),
                                color = scheme.onSurfaceVariant,
                                fontSize = 11.5.sp
                            )
                        }
                    }
                }
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    stringResource(R.string.splits_included_count, included, splits.size),
                    color = scheme.onSurfaceVariant,
                    fontSize = 12.sp
                )
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.close), color = scheme.primary, fontWeight = FontWeight.Normal)
            }
        }
    )
}

@Composable
private fun batteryParticlesSubtitle(
    levelPercent: Int,
    charging: Boolean,
    powerSave: Boolean
): String {
    val policy = particleBatteryPolicy(
        BatterySnapshot(levelPercent, charging, powerSave), batteryAware = true
    )
    // Resolve all branches unconditionally so no composable call sits in a
    // conditional branch or non-composable lambda.
    val powerSaverText = stringResource(R.string.setting_battery_power_saver)
    val chargingText = stringResource(R.string.setting_battery_charging)
    val pausedText = stringResource(R.string.setting_battery_paused)
    val minimalText = stringResource(R.string.setting_battery_minimal, levelPercent)
    val reducedText = stringResource(R.string.setting_battery_reduced, levelPercent)
    val fullText = stringResource(R.string.setting_battery_full, levelPercent)
    val hint = stringResource(R.string.setting_battery_thins_hint)
    val state = when {
        powerSave -> powerSaverText
        charging -> chargingText
        !policy.enabled -> pausedText
        policy.densityScale <= 0.15f -> minimalText
        policy.densityScale < 1f -> reducedText
        else -> fullText
    }
    return "$state $hint"
}

@Composable
private fun PreferenceRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
    accent: Color,
    hapticsEnabled: Boolean = true,
    icon: @Composable (Color) -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val haptics = rememberAppHaptics(hapticsEnabled)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable {
                haptics(AppHaptic.SELECT)
                onChange(!checked)
            }
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(38.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(accent.copy(alpha = 0.12f)),
            contentAlignment = Alignment.Center
        ) {
            icon(accent)
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(title, color = scheme.onSurface, fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
            Spacer(Modifier.height(2.dp))
            Text(subtitle, color = scheme.onSurfaceVariant, fontSize = 12.5.sp, lineHeight = 16.sp)
        }
        Spacer(Modifier.width(10.dp))
        Switch(
            checked = checked,
            onCheckedChange = null,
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
    accent: Color,
    icon: @Composable (Color) -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .clip(RoundedCornerShape(14.dp))
            .clickable { onClick() }
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(38.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(accent.copy(alpha = 0.12f)),
            contentAlignment = Alignment.Center
        ) {
            icon(accent)
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(title, color = scheme.onSurface, fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
            Spacer(Modifier.height(2.dp))
            Text(subtitle, color = scheme.onSurfaceVariant, fontSize = 12.5.sp, lineHeight = 16.sp)
        }
        Spacer(Modifier.width(6.dp))
        TextButton(onClick = onClick) {
            Text(actionLabel, color = scheme.primary, fontWeight = FontWeight.Medium, fontSize = 12.5.sp)
        }
    }
}

@Composable
private fun ParticleSliderRow(
    title: String,
    percent: Int,
    value: Float,
    valueRange: ClosedFloatingPointRange<Float>,
    onValueChange: (Float) -> Unit,
    onValueChangeFinished: (() -> Unit)? = null
) {
    val scheme = MaterialTheme.colorScheme
    Column(Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                title,
                color = scheme.onSurface,
                fontWeight = FontWeight.SemiBold,
                fontSize = 13.5.sp,
                modifier = Modifier.weight(1f)
            )
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(50.dp))
                    .background(scheme.primary)
                    .padding(horizontal = 10.dp, vertical = 3.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    stringResource(R.string.percent_format, percent),
                    color = scheme.onPrimary,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 12.sp,
                    maxLines = 1
                )
            }
        }
        Slider(
            value = value,
            onValueChange = onValueChange,
            onValueChangeFinished = onValueChangeFinished,
            valueRange = valueRange,
            colors = SliderDefaults.colors(
                thumbColor = scheme.onPrimary,
                activeTrackColor = scheme.primary,
                inactiveTrackColor = scheme.primary.copy(alpha = 0.2f)
            )
        )
    }
}

@Composable
private fun EffectChoice(
    option: BackgroundEffect,
    current: BackgroundEffect,
    previewBrush: Brush,
    particleSizeScale: Float,
    particleGlowScale: Float,
    onSelect: (BackgroundEffect) -> Unit,
    modifier: Modifier = Modifier
) {
    val scheme = MaterialTheme.colorScheme
    val selected = option == current
    val shape = RoundedCornerShape(24.dp)
    Box(
        modifier = modifier
            .heightIn(min = 96.dp)
            .clip(shape)
            .background(previewBrush)
            .border(
                if (selected) 2.dp else 1.dp,
                if (selected) scheme.primary else scheme.outline,
                shape
            )
            .semantics {
                role = Role.RadioButton
                this.selected = selected
            }
            .clickable { onSelect(option) }
    ) {
        // Live preview of this effect inside its own pill. Particle sizes
        // are relative to the canvas, so boost the scale to keep them a
        // readable size in the small tile.
        AmbientBackground(
            modifier = Modifier.fillMaxSize(),
            enabled = true,
            effect = option,
            sizeScale = (particleSizeScale * 2.4f).coerceIn(0.25f, 3f),
            glowScale = particleGlowScale,
            batteryPolicy = ParticleBatteryPolicy.FULL,
            // Static frozen pose per tile: 18 live loops in Settings
            // burned battery/CPU even while the main background ran.
            staticFrame = true
        )
        Box(
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .fillMaxWidth()
                .height(38.dp)
                .background(scheme.surface.copy(alpha = 0.82f))
                .padding(horizontal = 4.dp, vertical = 6.dp),
            contentAlignment = Alignment.Center
        ) {
            Text(
                stringResource(option.labelRes),
                color = if (selected) scheme.primary else scheme.onSurface,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                fontSize = 11.5.sp,
                lineHeight = 13.sp,
                maxLines = 2,
                textAlign = TextAlign.Center
            )
        }
        if (selected) {
            ChoiceCheckBadge(
                modifier = Modifier
                    .align(Alignment.TopEnd)
                    .padding(7.dp)
            )
        }
    }
}

@Composable
private fun ThemeStyleChoice(
    option: ThemeStyle,
    current: ThemeStyle,
    onSelect: (ThemeStyle) -> Unit,
    modifier: Modifier = Modifier
) {
    val scheme = MaterialTheme.colorScheme
    val selected = option == current
    Box(
        modifier = modifier
            .heightIn(min = 48.dp)
            .clip(RoundedCornerShape(24.dp))
            .background(if (selected) scheme.primary else Color.Transparent)
            .border(
                1.dp,
                if (selected) scheme.primary else scheme.outline,
                RoundedCornerShape(24.dp)
            )
            .semantics {
                role = Role.RadioButton
                this.selected = selected
            }
            .clickable { onSelect(option) },
        contentAlignment = Alignment.Center
    ) {
        Text(
            stringResource(option.labelRes),
            color = if (selected) scheme.onPrimary else scheme.onSurface,
            fontWeight = FontWeight.SemiBold,
            fontSize = 13.sp
        )
    }
}

@Composable
private fun ThemeDotChoice(
    option: ThemeMode,
    current: ThemeMode,
    enabled: Boolean,
    onSelect: (ThemeMode) -> Unit,
    modifier: Modifier = Modifier
) {
    val scheme = MaterialTheme.colorScheme
    val selected = option == current
    // il2patch dot: gradient page on top, card bottom-left, accent
    // bottom-right; selected gets a ring with a filled centre check.
    val pal = paletteFor(option, dark = true)
    val name = stringResource(option.labelRes)
    val cd = if (selected) stringResource(R.string.settings_theme_selected, name) else name
    Column(
        modifier = modifier
            .then(if (enabled) Modifier.clickable { onSelect(option) } else Modifier)
            .semantics {
                contentDescription = cd
                role = Role.RadioButton
                this.selected = selected
            },
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Canvas(Modifier.size(52.dp)) {
            val cx = size.width / 2f
            val cy = size.height / 2f
            val r = size.minDimension / 2f - 4.dp.toPx()
            clipPath(Path().apply { addOval(Rect(cx - r, cy - r, cx + r, cy + r)) }) {
                drawRect(
                    brush = Brush.linearGradient(
                        colors = listOf(pal.bg, pal.bgEnd),
                        start = Offset(cx - r, cy - r),
                        end = Offset(cx + r, cy)
                    ),
                    topLeft = Offset(cx - r, cy - r),
                    size = Size(2f * r, r)
                )
                drawRect(pal.card2, topLeft = Offset(cx - r, cy), size = Size(r, r))
                drawRect(pal.primary, topLeft = Offset(cx, cy), size = Size(r, r))
            }
            drawCircle(
                color = scheme.outline,
                radius = r,
                center = Offset(cx, cy),
                style = Stroke(1.dp.toPx())
            )
            if (selected) {
                drawCircle(
                    color = scheme.primary,
                    radius = r + 3.dp.toPx(),
                    center = Offset(cx, cy),
                    style = Stroke(3.dp.toPx())
                )
                drawCircle(color = scheme.primary, radius = r * 0.38f, center = Offset(cx, cy))
                val check = Path().apply {
                    moveTo(cx - r * 0.18f, cy + r * 0.02f)
                    lineTo(cx - r * 0.05f, cy + r * 0.17f)
                    lineTo(cx + r * 0.20f, cy - r * 0.17f)
                }
                drawPath(
                    check,
                    color = scheme.onPrimary,
                    style = Stroke(width = r * 0.12f, cap = StrokeCap.Round, join = StrokeJoin.Round)
                )
            }
        }
        Spacer(Modifier.height(2.dp))
        Text(
            name,
            color = if (selected) scheme.primary else scheme.onSurfaceVariant,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
            fontSize = 11.sp,
            maxLines = 1,
            modifier = if (enabled) Modifier else Modifier.alpha(0.55f)
        )
    }
}

@Composable
private fun ChoiceCheckBadge(modifier: Modifier = Modifier) {
    val scheme = MaterialTheme.colorScheme
    Box(
        modifier = modifier
            .size(20.dp)
            .clip(RoundedCornerShape(50.dp))
            .background(scheme.onPrimary),
        contentAlignment = Alignment.Center
    ) {
        Text(
            stringResource(R.string.check_mark),
            color = scheme.primary,
            fontWeight = FontWeight.Normal,
            fontSize = 11.sp,
            maxLines = 1
        )
    }
}

private fun formatTimestamp(ts: Long): String =
    SimpleDateFormat("MMM d, HH:mm", Locale.getDefault()).format(Date(ts))
