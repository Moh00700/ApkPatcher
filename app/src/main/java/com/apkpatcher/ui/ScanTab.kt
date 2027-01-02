package com.apkpatcher.ui
import com.apkpatcher.ui.theme.JetBrainsMonoFontFamily
import com.apkpatcher.ui.theme.TnumTextStyle

import android.widget.Toast
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.rememberCoroutineScope
import kotlinx.coroutines.launch
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import android.content.ClipData
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.toClipEntry
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.res.stringResource
import com.apkpatcher.R
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.AppInfo
import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.analyzer.FridaHookGenerator
import com.apkpatcher.analyzer.PairIpNativePatcher
import com.apkpatcher.analyzer.TamperRisk
import com.apkpatcher.patcher.ApkPatcher
import com.apkpatcher.ui.QuickFilter
import com.apkpatcher.ui.SortMode
import java.io.File

@Composable
private fun ScanActionCard(
    hasApp: Boolean,
    isImporting: Boolean,
    isScanning: Boolean,
    hasScanned: Boolean,
    isHistoryView: Boolean,
    results: List<AnalysisResult>,
    profile: AppProfile?,
    scanElapsedMs: Long = 0,
    scanPhase: String = "",
    scanProgress: Float = 0f,
    hapticsEnabled: Boolean = true,
    onPickApk: () -> Unit,
    onScan: () -> Unit,
    onCancelScan: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val haptics = rememberAppHaptics(hapticsEnabled)
    val statusText = when {
        isImporting -> "Loading app info from the picked file\u2026"
        !hasApp -> "No app loaded yet. Pick an APK or bundle to load its info, then scan it."
        isScanning -> {
            val phase = scanPhase.ifBlank { "Scanning" }.removeSuffix("\u2026")
            "$phase \u00b7 ${ScanProgressLogic.percent(scanProgress)}% \u00b7 " +
                "${formatScanDuration(scanElapsedMs)} \u00b7 ${results.size} finding(s) so far"
        }
        isHistoryView -> "Saved scan opened from history. Reload the APK below to scan it again."
        hasScanned -> "Scan complete in ${formatScanDuration(scanElapsedMs)} \u00b7 ${results.size} finding(s) \u00b7 ${results.count { isAutoPatchable(it, profile) }} patchable"
        else -> "App info is loaded. Tap Scan & analyze to look for possible findings."
    }
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, scheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Text(
                stringResource(R.string.scan_analyze),
                color = scheme.onSurfaceVariant,
                fontWeight = FontWeight.Normal,
                fontSize = 12.sp,
                letterSpacing = 1.sp
            )
            Spacer(Modifier.height(6.dp))
            Text(
                statusText, style = TnumTextStyle,
                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                color = scheme.onSurfaceVariant,
                fontSize = 12.5.sp,
                lineHeight = 18.sp
            )
            if (isScanning || isImporting) {
                Spacer(Modifier.height(10.dp))
                LinearProgressIndicator(
                    progress = { scanProgress.coerceIn(0f, 1f) },
                    modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(2.dp)),
                    color = scheme.primary,
                    trackColor = scheme.surfaceVariant
                )
            }
            if (!isHistoryView) {
                Spacer(Modifier.height(12.dp))
                when {
                    isImporting -> Button(
                        onClick = {},
                        enabled = false,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp),
                        shape = RoundedCornerShape(28.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = scheme.primary,
                            contentColor = scheme.onPrimary
                        )
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = scheme.onPrimary
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(stringResource(R.string.loading_app_info), fontWeight = FontWeight.Medium, fontSize = 13.sp)
                    }
                    !hasApp -> Button(
                        onClick = { haptics(AppHaptic.SELECT); onPickApk() },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp),
                        shape = RoundedCornerShape(28.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = scheme.primary,
                            contentColor = scheme.onPrimary
                        )
                    ) {
                        Text(stringResource(R.string.choose_apk_or_bundle), fontWeight = FontWeight.Medium, fontSize = 14.sp)
                    }
                    isScanning -> Button(
                        onClick = { haptics(AppHaptic.DESTRUCTIVE); onCancelScan() },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                        shape = RoundedCornerShape(28.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = scheme.errorContainer,
                            contentColor = scheme.error
                        )
                    ) {
                        Text(stringResource(R.string.stop_scan), fontWeight = FontWeight.Medium, fontSize = 13.5.sp)
                    }
                    else -> Button(
                        onClick = { haptics(AppHaptic.CONFIRM); onScan() },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp),
                        shape = RoundedCornerShape(28.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = scheme.primary,
                            contentColor = scheme.onPrimary
                        )
                    ) {
                        Text(
                            if (hasScanned) stringResource(R.string.scan_analyze_again) else stringResource(R.string.scan_analyze),
                            fontWeight = FontWeight.Medium,
                            fontSize = 14.sp
                        )
                    }
                }
            }
        }
    }
}

private enum class WorkspaceSection(val title: String) {
    ALL("Overview"),
    SECURITY("Security"),
    DEX("DEX"),
    RESOURCES("Resources"),
    NATIVE("Native"),
    WEB_ENGINE("Web & Engine")
}

private fun AnalysisResult.workspaceSection(): WorkspaceSection = when (type) {
    AnalysisResult.Type.ROOT_GATE,
    AnalysisResult.Type.TAMPER_CHECK,
    AnalysisResult.Type.INSTALL_SOURCE,
    AnalysisResult.Type.TLS_PINNING,
    AnalysisResult.Type.NETWORK_VERIFY,
    AnalysisResult.Type.LICENSE_GATE -> WorkspaceSection.SECURITY

    AnalysisResult.Type.RESOURCE_GATE,
    AnalysisResult.Type.UNITY_METADATA,
    AnalysisResult.Type.FLUTTER_SNAPSHOT,
    AnalysisResult.Type.XAMARIN_ASSEMBLY,
    AnalysisResult.Type.GODOT_SCRIPT,
    AnalysisResult.Type.UNREAL_PAK -> WorkspaceSection.RESOURCES

    AnalysisResult.Type.NATIVE_GATE,
    AnalysisResult.Type.PAIRIP_NATIVE -> WorkspaceSection.NATIVE

    AnalysisResult.Type.WEB_GATE,
    AnalysisResult.Type.HERMES_GATE,
    AnalysisResult.Type.LUA_GATE,
    AnalysisResult.Type.ENCRYPTED_CONFIG -> WorkspaceSection.WEB_ENGINE

    AnalysisResult.Type.BILLING_GATE,
    AnalysisResult.Type.PREF_GATE,
    AnalysisResult.Type.OBSCURED_LOGIC,
    AnalysisResult.Type.BRANCH_GATE,
    AnalysisResult.Type.FLAG_TOGGLE,
    AnalysisResult.Type.PREMIUM_CHECK,
    AnalysisResult.Type.COROUTINE_GATE,
    AnalysisResult.Type.TRACKER_CALL,
    AnalysisResult.Type.PROMOTED_CONTENT,
    AnalysisResult.Type.PAIRIP_GUARD -> WorkspaceSection.DEX
}

@Composable
private fun WorkspaceOverviewCard(
    total: Int,
    patchable: Int,
    highConfidence: Int,
    thirdParty: Int
) {
    val scheme = MaterialTheme.colorScheme
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        border = BorderStroke(1.dp, scheme.primary.copy(alpha = 0.28f)),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(
                        "ANALYSIS WORKSPACE",
                        color = scheme.primary,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 1.2.sp
                    )
                    Spacer(Modifier.height(3.dp))
                    Text(
                        "Scan intelligence",
                        color = scheme.onSurface,
                        fontSize = 18.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
                Text(
                    "$total findings",
                    color = scheme.onSurfaceVariant,
                    fontSize = 11.sp
                )
            }
            Spacer(Modifier.height(14.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                WorkspaceMetric("PATCHABLE", patchable.toString(), scheme.primary, Modifier.weight(1f))
                WorkspaceMetric("HIGH CONF.", highConfidence.toString(), scheme.tertiary, Modifier.weight(1f))
                WorkspaceMetric("THIRD-PARTY", thirdParty.toString(), scheme.secondary, Modifier.weight(1f))
            }
        }
    }
}

@Composable
private fun WorkspaceMetric(
    label: String,
    value: String,
    accent: androidx.compose.ui.graphics.Color,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f))
            .padding(horizontal = 10.dp, vertical = 11.dp)
    ) {
        Text(value, color = accent, fontSize = 20.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(3.dp))
        Text(
            label,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            fontSize = 8.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = 0.45.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
internal fun ResultsContent(
    targetName: String?,
    hasApp: Boolean,
    isImporting: Boolean,
    isScanning: Boolean,
    hasScanned: Boolean,
    errorMessage: String?,
    results: List<AnalysisResult>,
    profile: AppProfile?,
    plan: Map<String, ApkPatcher.PlannedPatch>,
    appInfo: AppInfo?,
    apkFile: File? = null,
    tamperRisks: List<TamperRisk> = emptyList(),
    autoSelectAll: Boolean,
    spoofInstallSource: Boolean,
    selected: Map<String, Boolean>,
    sortMode: SortMode = SortMode.CONFIDENCE,
    quickFilter: QuickFilter = QuickFilter.ALL,
    onCycleSort: () -> Unit = {},
    onQuickFilterChange: (QuickFilter) -> Unit = {},
    scanKey: Long,
    scanElapsedMs: Long = 0,
    scanPhase: String = "",
    scanProgress: Float = 0f,
    hapticsEnabled: Boolean = true,
    findSignal: Int,
    isHistoryView: Boolean,
    canReloadHistory: Boolean,
    onReloadHistory: () -> Unit,
    onPickApk: () -> Unit,
    onScan: () -> Unit,
    onCancelScan: () -> Unit,
    onToggleSelect: (AnalysisResult) -> Unit,
    onOpenPatch: () -> Unit,
    onQuickPatch: () -> Unit = {},
    onCustomRvaPatch: ((AnalysisResult, String, String) -> Unit)? = null,
    onReset: () -> Unit,
    onDismissError: () -> Unit
) {
    var query by remember(scanKey) { mutableStateOf("") }
    var typeFilter by remember(scanKey) { mutableStateOf<AnalysisResult.Type?>(null) }
    var workspaceSection by remember(scanKey) { mutableStateOf(WorkspaceSection.ALL) }
    val scrollState = rememberLazyListState()

    fun isSelected(r: AnalysisResult): Boolean =
        isFindingSelected(r, profile, selected, autoSelectAll, spoofInstallSource)

    val canPatch = !isHistoryView
    // Memoized on their real inputs: recomputing these on every
    // scanElapsedMs timer tick (which recomposes this tab while scanning)
    // wasted the filter work dozens of times per second. `selected` is a
    // SnapshotStateMap, so keying on it re-runs when its contents change.
    val selectedFindings = remember(results, profile, selected, autoSelectAll, spoofInstallSource, canPatch) {
        if (canPatch) results.filter { isSelected(it) } else emptyList()
    }
    val selectedCount = selectedFindings.size
    val selectedRunnable = selectedFindings.isNotEmpty() && selectedFindings.all { isAutoPatchable(it, profile) }
    val types = remember(results) { results.map { it.type }.distinct() }
    fun matchesQuickFilter(f: QuickFilter, r: AnalysisResult): Boolean = when (f) {
        QuickFilter.ALL -> true
        QuickFilter.PATCHABLE -> isAutoPatchable(r, profile)
        QuickFilter.MANUAL -> !isAutoPatchable(r, profile)
        QuickFilter.HIGH -> r.confidence >= HIGH_CONFIDENCE
        QuickFilter.ROOT -> r.type == AnalysisResult.Type.ROOT_GATE
    }
    val quickMatched = remember(results, profile, quickFilter) {
        results.filter { matchesQuickFilter(quickFilter, it) }
    }
    val quickCounts = remember(results, profile) {
        QuickFilter.entries.associateWith { f ->
            results.count { matchesQuickFilter(f, it) }
        }
    }
    val filtered = remember(quickMatched, workspaceSection, typeFilter, query, sortMode) {
        quickMatched.filter { r ->
            (workspaceSection == WorkspaceSection.ALL || r.workspaceSection() == workspaceSection) &&
                (typeFilter == null || r.type == typeFilter) &&
                (query.isBlank() ||
                    r.location.contains(query, ignoreCase = true) ||
                    r.method.contains(query, ignoreCase = true) ||
                    typeLabel(r.type).contains(query, ignoreCase = true) ||
                    r.description.contains(query, ignoreCase = true) ||
                    r.evidence.any { it.contains(query, ignoreCase = true) })
        }.let { list ->
            when (sortMode) {
                SortMode.CONFIDENCE -> list.sortedByDescending { it.confidence }
                SortMode.NAME -> list.sortedBy { it.location.lowercase() }
                SortMode.TYPE -> list.sortedWith(
                    compareBy<AnalysisResult> { typeLabel(it.type) }.thenByDescending { it.confidence }
                )
            }
        }
    }
    val showFindings = hasScanned || isScanning || isHistoryView
    // One-tap Quick Patch chip: shown once a scan completes and there is
    // something runnable (current selection) or recommendable.
    val quickPatchCount = remember(results, profile, selectedFindings, selectedRunnable) {
        if (selectedRunnable) selectedCount else results.count { isAutoPatchable(it, profile) && !it.risky }
    }
    val showQuickPatch = hasScanned && !isHistoryView && !isScanning && quickPatchCount > 0

    // Index of the search/filter/findings header item in the LazyColumn:
    // 0 = scan action card, then the conditional notice items above it.
    val findingsHeaderIndex = 1 +
        (if (showQuickPatch) 1 else 0) +
        (if (isImporting || hasApp) 1 else 0) +
        (if (errorMessage != null) 1 else 0) +
        (if (isHistoryView) 1 else 0) +
        (if (tamperRisks.isNotEmpty()) 1 else 0) +
        (if (hasScanned && results.isNotEmpty()) 1 else 0) +
        (if (profile != null && profile.engine != AppProfile.Engine.ANDROID) {
            1 + if (profile.workflow != null) 1 else 0
        } else {
            0
        })

    LaunchedEffect(findSignal) {
        if (findSignal > 0 && showFindings) {
            scrollState.animateScrollToItem(findingsHeaderIndex)
        }
    }

    LazyColumn(
        state = scrollState,
        modifier = Modifier
            .fillMaxSize()
            .imePadding()
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
        ScanActionCard(
            hasApp = hasApp,
            isImporting = isImporting,
            isScanning = isScanning,
            hasScanned = hasScanned,
            isHistoryView = isHistoryView,
            results = results,
            profile = profile,
            scanElapsedMs = scanElapsedMs,
            scanPhase = scanPhase,
            scanProgress = scanProgress,
            hapticsEnabled = hapticsEnabled,
            onPickApk = onPickApk,
            onScan = onScan,
            onCancelScan = onCancelScan
        )
        }
        if (showQuickPatch) {
            item {
                QuickPatchChip(count = quickPatchCount, onClick = onQuickPatch)
            }
        }
        if (isImporting) {
            item {
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            stringResource(R.string.scan_loading_info),
                            color = MaterialTheme.colorScheme.onSurface,
                            fontWeight = FontWeight.Medium,
                            fontSize = 14.sp
                        )
                        Text(
                            targetName ?: "Reading package metadata and icon",
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontSize = 11.5.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
            }
        } else if (hasApp) {
            item {
            AppInfoCard(appInfo, targetName, results, isScanning, hasScanned, profile)
            }
        }
        if (errorMessage != null) {
            item { ErrorCard(errorMessage, onDismissError) }
        }
        if (isHistoryView) {
            item { HistoryNotice(canReloadHistory, onReloadHistory) }
        }
        if (tamperRisks.isNotEmpty()) {
            item { TamperCard(tamperRisks) }
        }
        if (hasScanned) {
            if (results.isNotEmpty()) {
                item { RiskSummaryCard(riskSummary(results, tamperRisks)) }
                item {
                    WorkspaceOverviewCard(
                        total = results.size,
                        patchable = results.count { isAutoPatchable(it, profile) },
                        highConfidence = results.count { it.confidence >= HIGH_CONFIDENCE },
                        thirdParty = results.count { it.thirdParty }
                    )
                }
                item { DexExplorerCard(results) }
            }
            if (apkFile != null) item { ApkInspectorCard(apkFile, scanKey) }
        }
        if (profile != null && profile.engine != AppProfile.Engine.ANDROID) {
            item { ProfileBanner(profile) }
            val workflow = profile.workflow
            if (workflow != null) {
                item { EngineWorkflowCard(workflow) }
            }
        }

        if (showFindings) {
            item {
            if (hasScanned || isHistoryView) {
                Spacer(Modifier.height(12.dp))
                Row(Modifier.fillMaxWidth()) {
                    Button(
                        onClick = onOpenPatch,
                        enabled = canPatch && !isScanning && selectedRunnable,
                        modifier = Modifier.weight(1f).heightIn(min = 50.dp),
                        shape = RoundedCornerShape(28.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary, contentColor = MaterialTheme.colorScheme.onPrimary)
                    ) {
                        Text(
                            when {
                                isHistoryView -> "History view"
                                selectedCount > 0 && !selectedRunnable -> "$selectedCount selected · manual patch"
                                selectedCount > 0 -> "Review & patch ($selectedCount)"
                                else -> "Select findings to patch"
                            },
                            fontWeight = FontWeight.Normal,
                            fontSize = 12.5.sp
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    OutlinedButton(
                        onClick = onReset,
                        modifier = Modifier.heightIn(min = 50.dp),
                        shape = RoundedCornerShape(28.dp)
                    ) {
                        Text(stringResource(R.string.scan_new_tab), color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp)
                    }
                }
            }

            Spacer(Modifier.height(12.dp))
            Text(
                "WORKSPACE SECTIONS",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 1.sp
            )
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                verticalAlignment = Alignment.CenterVertically
            ) {
                WorkspaceSection.entries.forEachIndexed { index, section ->
                    if (index > 0) Spacer(Modifier.width(6.dp))
                    val sectionCount = if (section == WorkspaceSection.ALL) {
                        quickMatched.size
                    } else {
                        quickMatched.count { it.workspaceSection() == section }
                    }
                    FilterChipBox(
                        label = "${section.title} · $sectionCount",
                        color = MaterialTheme.colorScheme.primary,
                        active = workspaceSection == section
                    ) { workspaceSection = section }
                }
            }

            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    modifier = Modifier.weight(1f),
                    placeholder = { Text(stringResource(R.string.scan_search_hint), color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp) },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    textStyle = MaterialTheme.typography.bodyMedium.copy(color = MaterialTheme.colorScheme.onSurface, fontSize = 12.5.sp),
                    trailingIcon = searchClearIcon(query) { query = "" },
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = MaterialTheme.colorScheme.primary,
                        unfocusedBorderColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.65f),
                        cursorColor = MaterialTheme.colorScheme.primary,
                        focusedContainerColor = MaterialTheme.colorScheme.surface,
                        unfocusedContainerColor = MaterialTheme.colorScheme.surface
                    )
                )
                Spacer(Modifier.width(8.dp))
                val sortCd = stringResource(R.string.sort_findings_cd)
                OutlinedButton(
                    onClick = onCycleSort,
                    modifier = Modifier
                        .heightIn(min = 48.dp)
                        .semantics { contentDescription = sortCd },
                    shape = RoundedCornerShape(28.dp)
                ) {
                    SortIcon(color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(
                        sortMode.label(),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 12.sp,
                        maxLines = 1
                    )
                }
            }

            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                verticalAlignment = Alignment.CenterVertically
            ) {
                QuickFilter.entries.forEachIndexed { index, f ->
                    if (index > 0) Spacer(Modifier.width(6.dp))
                    FilterChipBox(
                        label = stringResource(R.string.scan_quick_filter_count, f.label(), quickCounts[f] ?: 0),
                        color = MaterialTheme.colorScheme.primary,
                        active = quickFilter == f
                    ) { onQuickFilterChange(f) }
                }
            }

            if (types.size > 1) {
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    FilterChipBox("ALL", MaterialTheme.colorScheme.primary, typeFilter == null) { typeFilter = null }
                    types.forEach { t ->
                        Spacer(Modifier.width(6.dp))
                        FilterChipBox(typeLabel(t), typeColor(t), typeFilter == t) {
                            typeFilter = if (typeFilter == t) null else t
                        }
                    }
                }
            }

            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        stringResource(R.string.findings),
                        modifier = Modifier.semantics { heading() },
                        color = MaterialTheme.colorScheme.onSurface,
                        style = MaterialTheme.typography.headlineSmall.copy(
                            fontSize = 22.sp, fontWeight = FontWeight.Bold
                        )
                    )
                    Text(
                        if (isScanning) {
                            "${scanPhase.ifBlank { "Scanning" }} \u00b7 ${ScanProgressLogic.percent(scanProgress)}% \u00b7 ${formatScanDuration(scanElapsedMs)} \u00b7 ${results.size} found"
                        } else if (scanElapsedMs > 0) {
                            "${filtered.size} of ${results.size} \u00b7 finished in ${formatScanDuration(scanElapsedMs)} \u00b7 showing ${quickFilter.label().lowercase()} \u00b7 sorted by ${sortMode.label()}"
                        } else {
                            "${filtered.size} of ${results.size} \u00b7 showing ${quickFilter.label().lowercase()} \u00b7 sorted by ${sortMode.label()}"
                        },
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 12.sp,
                        style = TnumTextStyle
                    )
                }
                TextButton(onClick = if (isScanning) onCancelScan else onReset) {
                    Text(
                        if (isScanning) "+ " + stringResource(R.string.stop_scan) else "+ " + stringResource(R.string.new_scan),
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.Medium,
                        fontSize = 13.sp
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            } // header item
            items(filtered, key = { "${it.type.name}:${it.methodSignature.ifBlank { it.location }}:${it.assetPath.orEmpty()}" }) { r ->
                    ResultCard(
                        modifier = Modifier.animateItem(),
                        r = r,
                        plan = plan[r.methodSignature],
                        selected = isSelected(r),
                        autoPatchable = isAutoPatchable(r, profile),
                        onToggleSelect = if (isAutoPatchable(r, profile) && canPatch) {
                            { onToggleSelect(r) }
                        } else {
                            null
                        },
                        onCustomRvaPatch = onCustomRvaPatch
                    )
                }
                if (filtered.isEmpty()) {
                    item {
                    AppCard {
                        Text(
                            when {
                                isScanning -> "${scanPhase.ifBlank { "Scanning" }} ${formatScanDuration(scanElapsedMs)}…"
                                results.isEmpty() -> "No premium gate findings were detected in this scan."
                                else -> "No findings match the current search or filter."
                            },
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontSize = 12.sp,
                            modifier = Modifier.fillMaxWidth().padding(vertical = 20.dp, horizontal = 16.dp),
                            textAlign = TextAlign.Center
                        )
                    }
                    }
                }
            item { Spacer(Modifier.height(16.dp)) }
        } else if (!isImporting && hasApp) {
            item {
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(Modifier.fillMaxWidth().padding(16.dp)) {
                    Text(
                        stringResource(R.string.scan_info_loaded),
                        color = MaterialTheme.colorScheme.onSurface,
                        fontWeight = FontWeight.Bold,
                        fontSize = 15.sp
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        stringResource(R.string.scan_no_findings_yet),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 12.5.sp,
                        lineHeight = 18.sp
                    )
                }
            }
            }
            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}

private val INSTALLER_PRESETS = listOf(
    "Play Store" to "com.android.vending",
    "Amazon Appstore" to "com.amazon.venezia",
    "Samsung Galaxy" to "com.sec.android.app.samsungapps",
    "F-Droid" to "org.fdroid.fdroid"
)

/** Friendly store name for a target package (the package itself if custom). */

private fun installerStoreLabel(targetPackage: String): String =
    INSTALLER_PRESETS.firstOrNull { it.second == targetPackage }?.first ?: targetPackage

@Composable
internal fun InstallSourceCard(
    checked: Boolean,
    detected: Int,
    canEdit: Boolean,
    targetPackage: String,
    onTargetChange: (String) -> Unit,
    onChange: (Boolean) -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    var showDetails by remember { mutableStateOf(false) }
    var expanded by remember { mutableStateOf(true) }
    val accent = if (checked) tealColor() else scheme.onSurfaceVariant
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(
            1.dp,
            if (checked) tealColor().copy(alpha = 0.55f) else scheme.outlineVariant
        ),
        colors = CardDefaults.outlinedCardColors(
            containerColor = scheme.surface
        )
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(
                        stringResource(R.string.scan_spoof_install_source),
                        color = scheme.onSurface,
                        fontWeight = FontWeight.Bold,
                        fontSize = 15.5.sp
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        stringResource(R.string.scan_spoof_install_source_sub),
                        color = scheme.onSurfaceVariant,
                        fontSize = 12.sp,
                        lineHeight = 17.sp
                    )
                }
                Spacer(Modifier.width(8.dp))
                CircleIconButton(onClick = { showDetails = !showDetails }, contentDescription = stringResource(R.string.scan_install_source_settings_cd)) {
                    GearIcon(color = accent, modifier = Modifier.size(20.dp))
                }
                Spacer(Modifier.width(8.dp))
                CircleIconButton(
                    onClick = { expanded = !expanded },
                    contentDescription = stringResource(if (expanded) R.string.scan_collapse_install_source else R.string.scan_expand_install_source)
                ) {
                    ChevronIcon(color = accent, modifier = Modifier.size(18.dp), expanded = expanded)
                }
            }
            if (expanded) {
            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .clickable(enabled = canEdit) { onChange(!checked) },
                verticalAlignment = Alignment.CenterVertically
            ) {
                Switch(
                    checked = checked,
                    onCheckedChange = null,
                    enabled = canEdit,
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = scheme.onPrimary,
                        checkedTrackColor = scheme.primary,
                        uncheckedThumbColor = scheme.onSurfaceVariant,
                        uncheckedTrackColor = scheme.surfaceVariant
                    )
                )
                Spacer(Modifier.width(6.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        if (checked) {
                            "On · reports as \"${installerStoreLabel(targetPackage)}\""
                        } else {
                            "Off · unchanged"
                        },
                        color = if (checked) tealColor() else scheme.onSurface,
                        fontWeight = FontWeight.Medium,
                        fontSize = 12.5.sp,
                        lineHeight = 16.sp
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        if (detected > 0) {
                            "$detected check(s) found"
                        } else {
                            "No installer check found"
                        },
                        color = if (detected > 0) scheme.onSurfaceVariant else orangeColor(),
                        fontSize = 11.sp,
                        lineHeight = 15.sp
                    )
                }
            }
            if (showDetails) {
                Spacer(Modifier.height(10.dp))
                Box(
                    Modifier
                        .fillMaxWidth()
                        .height(1.dp)
                        .background(scheme.outline.copy(alpha = 0.35f))
                )
                Spacer(Modifier.height(10.dp))
                Text(
                    stringResource(R.string.scan_target_store),
                    color = scheme.onSurface,
                    fontWeight = FontWeight.Normal,
                    fontSize = 12.sp
                )
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    val presets = INSTALLER_PRESETS
                    presets.forEachIndexed { index, (label, pkg) ->
                        if (index > 0) Spacer(Modifier.width(6.dp))
                        FilterChipBox(
                            label = label,
                            color = scheme.primary,
                            active = targetPackage == pkg
                        ) { onTargetChange(pkg) }
                    }
                }
                Spacer(Modifier.height(8.dp))
                var customTarget by remember(targetPackage) { mutableStateOf(targetPackage) }
                OutlinedTextField(
                    value = customTarget,
                    onValueChange = { text ->
                        customTarget = text
                        if (text.isNotBlank()) onTargetChange(text)
                    },
                    enabled = canEdit,
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text(stringResource(R.string.scan_custom_store), fontSize = 12.sp) },
                    placeholder = { Text(stringResource(R.string.scan_store_example), fontSize = 12.5.sp) },
                    shape = RoundedCornerShape(14.dp),
                    textStyle = MaterialTheme.typography.bodyMedium.copy(color = scheme.onSurface, fontSize = 13.sp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = scheme.primary,
                        unfocusedBorderColor = scheme.outline.copy(alpha = 0.65f),
                        cursorColor = scheme.primary,
                        focusedContainerColor = scheme.surface,
                        unfocusedContainerColor = scheme.surface
                    )
                )
                Spacer(Modifier.height(10.dp))
                Text(
                    stringResource(R.string.scan_store_note),
                    color = scheme.onSurfaceVariant,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp
                )
            }
            } // if (expanded)
        }
    }
}

/**
 * Full-width one-tap "Quick Patch (Recommended)" chip shown after a
 * scan completes. Tapping runs the ScannerScreen quick-patch action
 * (selected runnable findings, or the recommended fallback) through
 * the normal summary confirmation.
 */
@Composable
private fun QuickPatchChip(count: Int, onClick: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .clip(RoundedCornerShape(50.dp))
            .background(scheme.primary.copy(alpha = 0.14f))
            .border(1.dp, scheme.primary.copy(alpha = 0.45f), RoundedCornerShape(50.dp))
            .clickable { onClick() }
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        SparklesIcon(color = scheme.primary, modifier = Modifier.size(18.dp))
        Spacer(Modifier.width(8.dp))
        Text(
            stringResource(R.string.scan_quick_patch_chip),
            color = scheme.primary,
            fontWeight = FontWeight.SemiBold,
            fontSize = 13.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        if (count > 0) {
            Spacer(Modifier.width(8.dp))
            Text(
                stringResource(R.string.scan_quick_patch_count, count),
                color = scheme.primary,
                fontSize = 11.sp,
                maxLines = 1
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ResultCard(
    modifier: Modifier = Modifier,
    r: AnalysisResult,
    plan: ApkPatcher.PlannedPatch? = null,
    selected: Boolean = true,
    autoPatchable: Boolean = r.patchable,
    onToggleSelect: (() -> Unit)? = null,
    onCustomRvaPatch: ((AnalysisResult, String, String) -> Unit)? = null
) {
    var expanded by remember(r.methodSignature) { mutableStateOf(false) }
    val color = typeColor(r.type)
    val clipboard = LocalClipboard.current
    val clipboardScope = rememberCoroutineScope()
    val context = LocalContext.current

    AppCard(
        modifier = modifier,
        borderColor = color.copy(alpha = 0.55f)
    ) {
        Column(
            Modifier.fillMaxWidth().padding(16.dp)
                .animateContentSize(rememberAppSpring())
        ) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.Top) {
                // FlowRow: on narrow phones (320-360dp) the extra badges
                // wrap under the type badge instead of squeezing/clipping
                // the confidence pill at the end of the row.
                FlowRow(
                    modifier = Modifier.weight(1f),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    TypeBadge(r.type, color)
                    if (r.thirdParty) {
                        Box(
                            Modifier
                                .clip(RoundedCornerShape(12.dp))
                                .background(orangeColor().copy(alpha = 0.18f))
                                .padding(horizontal = 6.dp, vertical = 2.dp)
                        ) {
                            Text(
                                stringResource(R.string.scan_third_party_manual),
                                color = orangeColor(),
                                fontWeight = FontWeight.Normal,
                                fontSize = 10.5.sp,
                                letterSpacing = 0.4.sp
                            )
                        }
                    }
                    if (r.serverEnforced) {
                        Box(
                            Modifier
                                .clip(RoundedCornerShape(12.dp))
                                .background(blueColor().copy(alpha = 0.18f))
                                .padding(horizontal = 6.dp, vertical = 2.dp)
                        ) {
                            Text(
                                stringResource(R.string.scan_server_check),
                                color = blueColor(),
                                fontWeight = FontWeight.Normal,
                                fontSize = 10.5.sp,
                                letterSpacing = 0.4.sp
                            )
                        }
                    }
                }
                Spacer(Modifier.width(6.dp))
                Box(
                    Modifier
                        .clip(RoundedCornerShape(50.dp))
                        .background(color.copy(alpha = 0.14f))
                        .padding(horizontal = 8.dp, vertical = 3.dp)
                ) {
                    Text(
                        stringResource(R.string.scan_confidence_line, confidenceLabel(r.confidence), r.confidence),
                        color = color,
                        fontWeight = FontWeight.Normal,
                        fontSize = 10.5.sp,
                        letterSpacing = 0.3.sp
                    )
                }
            }

            if (autoPatchable && onToggleSelect != null) {
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .semantics { role = Role.Checkbox }
                        .clickable { onToggleSelect() },
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Checkbox(
                        checked = selected,
                        onCheckedChange = null,
                        modifier = Modifier.size(24.dp),
                        colors = CheckboxDefaults.colors(
                            checkedColor = color,
                            uncheckedColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            checkmarkColor = contrastingContentColor(color)
                        )
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        when {
                            selected -> "Included in auto-patch"
                            r.risky -> "Risky, excluded; tap to include"
                            else -> "Excluded, tap to include"
                        },
                        color = if (selected) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 11.5.sp
                    )
                }
            }

            Spacer(Modifier.height(10.dp))
            Text(
                r.location,
                color = MaterialTheme.colorScheme.onSurface,
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 12.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(6.dp))
            Text(
                r.description,
                modifier = Modifier.animateContentSize(rememberAppSpring()),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 12.5.sp,
                lineHeight = 17.sp,
                maxLines = if (expanded) Int.MAX_VALUE else 3,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(4.dp))
            Text(
                stringResource(R.string.scan_why_prefix, findingWhy(r)),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 11.sp,
                lineHeight = 15.sp
            )

            Spacer(Modifier.height(10.dp))
            LinearProgressIndicator(
                progress = { r.confidence / 100f },
                modifier = Modifier.fillMaxWidth().height(3.dp).clip(RoundedCornerShape(2.dp)),
                color = color,
                trackColor = color.copy(alpha = 0.15f)
            )

            Spacer(Modifier.height(12.dp))
            ExpandableCard(
                expanded = expanded,
                onToggle = { expanded = !expanded },
                chevronColor = color,
                title = {
                Text(
                    when {
                        expanded -> "Hide patch steps"
                        autoPatchable -> "How to patch"
                        else -> "Manual patch steps"
                    },
                    color = color,
                    fontWeight = FontWeight.Normal,
                    fontSize = 12.5.sp
                )
                }
            ) {
                Column {
                Spacer(Modifier.height(10.dp))

                if (plan != null) {
                    val pColor = if (plan.applicable) greenColor() else redColor()
                    Box(
                        Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant)
                            .padding(10.dp)
                    ) {
                        Column {
                            Text(
                                if (plan.applicable) "Planned patch · ${plan.strategy.name}" else "Manual patch only",
                                color = pColor,
                                fontWeight = FontWeight.Normal,
                                fontSize = 10.sp,
                                letterSpacing = 0.5.sp
                            )
                            Spacer(Modifier.height(3.dp))
                            Text(
                                plan.detail,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 10.5.sp
                            )
                            if (plan.before.isNotBlank() && plan.after.isNotBlank()) {
                                Spacer(Modifier.height(8.dp))
                                Text(
                                    stringResource(R.string.scan_before_after),
                                    color = pColor,
                                    fontWeight = FontWeight.Normal,
                                    fontSize = 10.sp,
                                    letterSpacing = 0.5.sp
                                )
                                Spacer(Modifier.height(4.dp))
                                BeforeAfterDiff(
                                    before = plan.before,
                                    after = plan.after,
                                    language = diffLanguageForClassName(plan.className)
                                )
                            }
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                }

                if (r.evidence.isNotEmpty()) {
                    Text(
                        stringResource(R.string.scan_evidence),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontWeight = FontWeight.Normal,
                        fontSize = 10.sp,
                        letterSpacing = 1.sp
                    )
                    Spacer(Modifier.height(6.dp))
                    r.evidence.forEach { e ->
                        Box(
                            Modifier
                                .fillMaxWidth()
                                .padding(bottom = 4.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(MaterialTheme.colorScheme.surfaceVariant)
                                .padding(horizontal = 8.dp, vertical = 5.dp)
                        ) {
                            Text(
                                e,
                                color = color,
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 10.5.sp
                            )
                        }
                    }
                    if (r.scoreBreakdown.isNotEmpty()) {
                        Spacer(Modifier.height(10.dp))
                        Text(
                            stringResource(R.string.scan_score),
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontWeight = FontWeight.Normal,
                            fontSize = 10.sp,
                            letterSpacing = 1.sp
                        )
                        Spacer(Modifier.height(6.dp))
                        r.scoreBreakdown.forEach { line ->
                            Text(
                                line,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 10.sp,
                                modifier = Modifier.padding(bottom = 2.dp)
                            )
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Text(
                        stringResource(R.string.scan_patch_steps),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontWeight = FontWeight.Normal,
                        fontSize = 10.sp,
                        letterSpacing = 1.sp
                    )
                    Spacer(Modifier.height(6.dp))
                }

                r.steps.forEachIndexed { index, step ->
                    val hasCommand = step.contains('`')
                    Row(Modifier.fillMaxWidth().padding(bottom = 6.dp)) {
                        Text(
                            "${index + 1}.",
                            color = color,
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 11.5.sp,
                            modifier = Modifier.width(22.dp)
                        )
                        Text(
                            step,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontSize = 12.sp,
                            modifier = if (hasCommand) Modifier.weight(1f) else Modifier
                        )
                        if (hasCommand) {
                            Spacer(Modifier.width(6.dp))
                            TextButton(onClick = {
                                // Copy the actual command(s) from the step's
                                // backtick segments, not the whole prose step.
                                val commands = extractBacktickCommands(step)
                                clipboardScope.launch {
                                    clipboard.setClipEntry(
                                        ClipData.newPlainText(
                                            "command",
                                            commands.ifEmpty { listOf(step) }.joinToString("\n")
                                        ).toClipEntry()
                                    )
                                }
                                Toast.makeText(
                                    context,
                                    if (commands.isEmpty()) context.getString(R.string.scan_copied_step) else context.getString(R.string.scan_copied_command),
                                    Toast.LENGTH_SHORT
                                ).show()
                            }) {
                                Text(
                                    stringResource(R.string.action_copy),
                                    color = color,
                                    fontWeight = FontWeight.Normal,
                                    fontSize = 10.5.sp
                                )
                            }
                        }
                    }
                }
                if (r.patchHint.isNotBlank()) {
                    Spacer(Modifier.height(4.dp))
                    Box(
                        Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant)
                    ) {
                        Text(
                            r.patchHint,
                            color = MaterialTheme.colorScheme.onSurface,
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 11.sp,
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                }

                TextButton(onClick = {
                    clipboardScope.launch {
                        clipboard.setClipEntry(
                            ClipData.newPlainText(context.getString(R.string.scan_finding_clip_label), copyText(r)).toClipEntry()
                        )
                    }
                    Toast.makeText(context, context.getString(R.string.scan_copied_steps), Toast.LENGTH_SHORT).show()
                }) {
                    Text(
                        stringResource(R.string.action_copy_steps),
                        color = color,
                        fontWeight = FontWeight.Normal,
                        fontSize = 11.5.sp
                    )
                }

                TextButton(onClick = {
                    clipboardScope.launch {
                        clipboard.setClipEntry(
                            ClipData.newPlainText(
                                context.getString(R.string.scan_frida_hook),
                                FridaHookGenerator.generate(r)
                            ).toClipEntry()
                        )
                    }
                    Toast.makeText(context, context.getString(R.string.scan_copied_frida), Toast.LENGTH_SHORT).show()
                }) {
                    Text(
                        stringResource(R.string.scan_copy_frida),
                        color = color,
                        fontWeight = FontWeight.Normal,
                        fontSize = 11.5.sp
                    )
                }

                if (onCustomRvaPatch != null && !r.assetPath.isNullOrBlank() &&
                    (r.patchEngine == PairIpNativePatcher.PATCH_ENGINE ||
                        r.type == AnalysisResult.Type.NATIVE_GATE)
                ) {
                    var rvaText by remember(r.methodSignature) { mutableStateOf("") }
                    var rvaBytesText by remember(r.methodSignature) { mutableStateOf("") }
                    var rvaError by remember(r.methodSignature) { mutableStateOf<String?>(null) }
                    Spacer(Modifier.height(8.dp))
                    Text(
                        stringResource(R.string.scan_custom_rva_title),
                        color = MaterialTheme.colorScheme.onSurface,
                        fontWeight = FontWeight.Normal,
                        fontSize = 12.5.sp
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        stringResource(R.string.scan_custom_rva_note, r.assetPath),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 11.5.sp,
                        lineHeight = 16.sp
                    )
                    Spacer(Modifier.height(6.dp))
                    OutlinedTextField(
                        value = rvaText,
                        onValueChange = { rvaText = it },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        label = { Text(stringResource(R.string.scan_rva_label), fontSize = 12.sp) },
                        placeholder = { Text(stringResource(R.string.scan_rva_example), fontSize = 12.5.sp) },
                        shape = RoundedCornerShape(14.dp)
                    )
                    Spacer(Modifier.height(6.dp))
                    OutlinedTextField(
                        value = rvaBytesText,
                        onValueChange = { rvaBytesText = it },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        label = { Text(stringResource(R.string.scan_patch_bytes_label), fontSize = 12.sp) },
                        placeholder = { Text(stringResource(R.string.scan_patch_bytes_example), fontSize = 12.5.sp) },
                        shape = RoundedCornerShape(14.dp)
                    )
                    if (rvaError != null) {
                        Spacer(Modifier.height(4.dp))
                        Text(rvaError ?: "", color = redColor(), fontSize = 11.sp)
                    }
                    Spacer(Modifier.height(6.dp))
                    Button(
                        onClick = {
                            val rvaOk = rvaText.trim().removePrefix("0x").toLongOrNull(16) != null
                            val bytesOk = PairIpNativePatcher.parseHexBytes(rvaBytesText) != null
                            if (!rvaOk || !bytesOk) {
                                rvaError = context.getString(R.string.scan_rva_error)
                            } else {
                                rvaError = null
                                onCustomRvaPatch(r, rvaText.trim(), rvaBytesText.trim())
                            }
                        },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                        shape = RoundedCornerShape(28.dp)
                    ) {
                        Text(stringResource(R.string.scan_apply_rva), fontWeight = FontWeight.Normal, fontSize = 12.5.sp)
                    }
                }
            
                }
            }

        }
    }
}
