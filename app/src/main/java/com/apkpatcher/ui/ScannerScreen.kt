package com.apkpatcher.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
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
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.AppInfo
import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.analyzer.EngineWorkflow
import com.apkpatcher.analyzer.TamperRisk
import com.apkpatcher.data.local.ScanRecord
import com.apkpatcher.patcher.ApkPatcher

@Composable
fun ScannerScreen(
    targetName: String?,
    isScanning: Boolean,
    isPatching: Boolean,
    patchStatus: String?,
    patchedApkPath: String?,
    patchReport: ApkPatcher.PatchReport? = null,
    errorMessage: String?,
    results: List<AnalysisResult>,
    profile: AppProfile? = null,
    plan: Map<String, ApkPatcher.PlannedPatch> = emptyMap(),
    appInfo: AppInfo? = null,
    tamperRisks: List<TamperRisk> = emptyList(),
    history: List<ScanRecord> = emptyList(),
    autoSelectAll: Boolean = true,
    saveHistory: Boolean = true,
    appVersion: String = "",
    scanKey: Long = 0,
    isHistoryView: Boolean = false,
    canReloadHistory: Boolean = false,
    themeMode: ThemeMode = ThemeMode.AURORA,
    onThemeModeChange: (ThemeMode) -> Unit = {},
    onPickApk: () -> Unit,
    onCancelScan: () -> Unit,
    onAutoPatch: (List<AnalysisResult>) -> Unit,
    onInstall: () -> Unit,
    onReset: () -> Unit,
    onDismissError: () -> Unit,
    onOpenHistoryRecord: (ScanRecord) -> Unit = {},
    onRescanHistoryRecord: (ScanRecord) -> Unit = {},
    onReloadHistory: () -> Unit = {},
    onDeleteHistory: (Long) -> Unit = {},
    onClearHistory: () -> Unit = {},
    onAutoSelectAllChange: (Boolean) -> Unit = {},
    onSaveHistoryChange: (Boolean) -> Unit = {},
    onOpenInstallSettings: () -> Unit = {}
) {
    var showHistory by remember { mutableStateOf(false) }
    var showSettings by remember { mutableStateOf(false) }
    var sortMode by remember { mutableStateOf(SortMode.CONFIDENCE) }
    var quickFilter by remember { mutableStateOf(QuickFilter.ALL) }

    fun goToScan() {
        showHistory = false
        showSettings = false
        if (isHistoryView) onReset()
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        bottomBar = {
            BottomNav(
                historySelected = showHistory,
                settingsSelected = showSettings,
                onScan = { goToScan() },
                onHistory = { showHistory = true },
                onSettings = { showSettings = true }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .background(MaterialTheme.colorScheme.background)
        ) {
            TopBar(
                targetName = targetName,
                tamperRisks = tamperRisks,
                onPickApk = onPickApk,
                onOpenHistory = { showHistory = true },
                onOpenSettings = { showSettings = true }
            )
            NavChips(
                sortMode = sortMode,
                quickFilter = quickFilter,
                scanSelected = !showHistory && !isHistoryView,
                historySelected = showHistory || isHistoryView,
                onCycleSort = { sortMode = sortMode.next() },
                onCycleFilter = { quickFilter = quickFilter.next() },
                onScan = { goToScan() },
                onHistory = { showHistory = true }
            )

            if (results.isEmpty() && !isScanning && !isHistoryView && tamperRisks.isEmpty() && errorMessage == null) {
                EmptyState(onPickApk)
            } else {
                ResultsContent(
                    targetName = targetName,
                    isScanning = isScanning,
                    isPatching = isPatching,
                    patchStatus = patchStatus,
                    patchedApkPath = patchedApkPath,
                    patchReport = patchReport,
                    errorMessage = errorMessage,
                    results = results,
                    profile = profile,
                    plan = plan,
                    appInfo = appInfo,
                    tamperRisks = tamperRisks,
                    autoSelectAll = autoSelectAll,
                    sortMode = sortMode,
                    quickFilter = quickFilter,
                    scanKey = scanKey,
                    isHistoryView = isHistoryView,
                    canReloadHistory = canReloadHistory,
                    onReloadHistory = onReloadHistory,
                    onCancelScan = onCancelScan,
                    onAutoPatch = onAutoPatch,
                    onInstall = onInstall,
                    onReset = onReset,
                    onDismissError = onDismissError
                )
            }
        }
    }

    if (showHistory) {
        HistoryDialog(
            records = history,
            onOpen = { rec ->
                showHistory = false
                onOpenHistoryRecord(rec)
            },
            onRescan = { rec ->
                showHistory = false
                onRescanHistoryRecord(rec)
            },
            onDelete = onDeleteHistory,
            onClear = onClearHistory,
            onDismiss = { showHistory = false }
        )
    }

    if (showSettings) {
        SettingsDialog(
            autoSelectAll = autoSelectAll,
            saveHistory = saveHistory,
            appVersion = appVersion,
            themeMode = themeMode,
            onThemeModeChange = onThemeModeChange,
            onAutoSelectAllChange = onAutoSelectAllChange,
            onSaveHistoryChange = onSaveHistoryChange,
            onOpenInstallSettings = {
                showSettings = false
                onOpenInstallSettings()
            },
            onDismiss = { showSettings = false }
        )
    }
}

private enum class SortMode { CONFIDENCE, NAME, TYPE }

private enum class QuickFilter { ALL, PATCHABLE, MANUAL, ROOT }

private fun SortMode.next(): SortMode = when (this) {
    SortMode.CONFIDENCE -> SortMode.NAME
    SortMode.NAME -> SortMode.TYPE
    SortMode.TYPE -> SortMode.CONFIDENCE
}

private fun QuickFilter.next(): QuickFilter = when (this) {
    QuickFilter.ALL -> QuickFilter.PATCHABLE
    QuickFilter.PATCHABLE -> QuickFilter.MANUAL
    QuickFilter.MANUAL -> QuickFilter.ROOT
    QuickFilter.ROOT -> QuickFilter.ALL
}

private fun SortMode.label(): String = when (this) {
    SortMode.CONFIDENCE -> "confidence"
    SortMode.NAME -> "name"
    SortMode.TYPE -> "type"
}

private fun QuickFilter.label(): String = when (this) {
    QuickFilter.ALL -> "ALL"
    QuickFilter.PATCHABLE -> "PATCHABLE"
    QuickFilter.MANUAL -> "MANUAL"
    QuickFilter.ROOT -> "ROOT GATE"
}

@Composable
private fun TopBar(
    targetName: String?,
    tamperRisks: List<TamperRisk>,
    onPickApk: () -> Unit,
    onOpenHistory: () -> Unit,
    onOpenSettings: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val highRisk = tamperRisks.any { it.severity == TamperRisk.Severity.HIGH }
    val anyRisk = tamperRisks.isNotEmpty()
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Row(
            modifier = Modifier
                .weight(1f)
                .height(52.dp)
                .clip(RoundedCornerShape(26.dp))
                .background(scheme.surfaceVariant)
                .clickable(onClick = onPickApk)
                .padding(horizontal = 9.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(36.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(scheme.primary),
                contentAlignment = Alignment.Center
            ) {
                Text("AP", color = scheme.onPrimary, fontWeight = FontWeight.Black, fontSize = 12.sp)
            }
            Spacer(Modifier.width(10.dp))
            Text(
                targetName ?: "Select an APK, .apks or .xapk\u2026",
                color = scheme.onSurfaceVariant,
                fontSize = 13.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            ShieldIcon(
                color = when {
                    highRisk -> scheme.error
                    anyRisk -> Orange
                    else -> scheme.onSurfaceVariant
                },
                ok = !anyRisk,
                modifier = Modifier.size(22.dp)
            )
        }
        Spacer(Modifier.width(10.dp))
        CircleIconButton(onClick = onOpenSettings) {
            GearIcon(color = scheme.onSurfaceVariant, modifier = Modifier.size(20.dp))
        }
        Spacer(Modifier.width(8.dp))
        Box(
            modifier = Modifier
                .size(44.dp)
                .clip(RoundedCornerShape(50.dp))
                .background(scheme.primaryContainer)
                .clickable(onClick = onOpenHistory),
            contentAlignment = Alignment.Center
        ) {
            ClockIcon(color = scheme.onPrimaryContainer, modifier = Modifier.size(20.dp))
        }
    }
}

@Composable
private fun NavChips(
    sortMode: SortMode,
    quickFilter: QuickFilter,
    scanSelected: Boolean,
    historySelected: Boolean,
    onCycleSort: () -> Unit,
    onCycleFilter: () -> Unit,
    onScan: () -> Unit,
    onHistory: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        CircleIconButton(onClick = onCycleSort) {
            SortIcon(color = scheme.onSurfaceVariant, modifier = Modifier.size(20.dp))
        }
        Spacer(Modifier.width(8.dp))
        CircleIconButton(onClick = onCycleFilter) {
            ListIcon(color = scheme.onSurfaceVariant, modifier = Modifier.size(20.dp))
        }
        Spacer(Modifier.width(12.dp))
        Box(
            Modifier
                .width(1.dp)
                .height(24.dp)
                .background(scheme.outline)
        )
        Spacer(Modifier.width(12.dp))
        NavPill(
            label = "Scan",
            selected = scanSelected,
            onClick = onScan
        ) { color -> HomeIcon(color = color, modifier = Modifier.size(18.dp)) }
        Spacer(Modifier.width(8.dp))
        NavPill(
            label = "History",
            selected = historySelected,
            onClick = onHistory
        ) { color -> ClockIcon(color = color, modifier = Modifier.size(18.dp)) }
        if (quickFilter != QuickFilter.ALL || sortMode != SortMode.CONFIDENCE) {
            Spacer(Modifier.weight(1f))
            val bits = ArrayList<String>()
            if (sortMode != SortMode.CONFIDENCE) bits.add(sortMode.label().uppercase())
            if (quickFilter != QuickFilter.ALL) bits.add(quickFilter.label())
            Text(
                bits.joinToString(" \u00b7 "),
                color = scheme.onSurfaceVariant,
                fontWeight = FontWeight.Bold,
                fontSize = 10.sp,
                letterSpacing = 0.5.sp
            )
        }
    }
}

@Composable
private fun CircleIconButton(onClick: () -> Unit, content: @Composable () -> Unit) {
    Box(
        modifier = Modifier
            .size(44.dp)
            .clip(RoundedCornerShape(50.dp))
            .background(MaterialTheme.colorScheme.surfaceVariant)
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        content()
    }
}

@Composable
private fun NavPill(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    icon: @Composable (Color) -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .clip(RoundedCornerShape(50.dp))
            .background(if (selected) scheme.primary else scheme.surfaceVariant)
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        icon(if (selected) scheme.onPrimary else scheme.onSurfaceVariant)
        Spacer(Modifier.width(7.dp))
        Text(
            label,
            color = if (selected) scheme.onPrimary else scheme.onSurfaceVariant,
            fontWeight = FontWeight.Bold,
            fontSize = 13.sp
        )
    }
}

@Composable
private fun BottomNav(
    historySelected: Boolean,
    settingsSelected: Boolean,
    onScan: () -> Unit,
    onHistory: () -> Unit,
    onSettings: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(horizontal = 16.dp, vertical = 10.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .shadow(10.dp, RoundedCornerShape(32.dp))
                .clip(RoundedCornerShape(32.dp))
                .background(scheme.surface)
                .padding(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            BottomNavItem(
                modifier = Modifier.weight(1f),
                label = "Scan",
                selected = !historySelected && !settingsSelected,
                onClick = onScan
            ) { color -> HomeIcon(color = color, modifier = Modifier.size(21.dp)) }
            BottomNavItem(
                modifier = Modifier.weight(1f),
                label = "History",
                selected = historySelected,
                onClick = onHistory
            ) { color -> ClockIcon(color = color, modifier = Modifier.size(21.dp)) }
            BottomNavItem(
                modifier = Modifier.weight(1f),
                label = "Settings",
                selected = settingsSelected,
                onClick = onSettings
            ) { color -> GearIcon(color = color, modifier = Modifier.size(21.dp)) }
        }
    }
}

@Composable
private fun BottomNavItem(
    modifier: Modifier = Modifier,
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    icon: @Composable (Color) -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    Box(
        modifier = modifier
            .height(48.dp)
            .clip(RoundedCornerShape(24.dp))
            .background(if (selected) scheme.primaryContainer else Color.Transparent)
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            icon(if (selected) scheme.onPrimaryContainer else scheme.onSurfaceVariant)
            if (selected) {
                Spacer(Modifier.width(7.dp))
                Text(
                    label,
                    color = scheme.onPrimaryContainer,
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.sp
                )
            }
        }
    }
}

@Composable
private fun EmptyState(onPickApk: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 8.dp)
    ) {
        HeroCard()

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 12.dp),
            horizontalArrangement = Arrangement.Center,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                Modifier
                    .width(26.dp)
                    .height(8.dp)
                    .clip(RoundedCornerShape(4.dp))
                    .background(scheme.primary)
            )
            Spacer(Modifier.width(6.dp))
            Box(
                Modifier
                    .size(8.dp)
                    .clip(RoundedCornerShape(4.dp))
                    .background(scheme.onSurfaceVariant.copy(alpha = 0.35f))
            )
            Spacer(Modifier.width(6.dp))
            Box(
                Modifier
                    .size(8.dp)
                    .clip(RoundedCornerShape(4.dp))
                    .background(scheme.onSurfaceVariant.copy(alpha = 0.35f))
            )
        }

        SelectBanner(onPickApk)

        Text(
            "What it does",
            color = scheme.onSurface,
            fontWeight = FontWeight.Bold,
            fontSize = 20.sp,
            modifier = Modifier.padding(top = 20.dp, bottom = 12.dp)
        )

        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            CapabilityCard(
                Modifier.weight(1f), Blue, "Gate tracing",
                "App-own premium, billing and root gates with evidence"
            ) { SearchIcon(color = it, modifier = Modifier.size(24.dp)) }
            CapabilityCard(
                Modifier.weight(1f), Green, "Anti-tamper alerts",
                "Signature and integrity risk warnings before patching"
            ) { ShieldIcon(color = it, modifier = Modifier.size(24.dp)) }
        }
        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            CapabilityCard(
                Modifier.weight(1f), Orange, "Step-by-step fixes",
                "Exact patch instructions for every finding"
            ) { ListIcon(color = it, modifier = Modifier.size(24.dp)) }
            CapabilityCard(
                Modifier.weight(1f), Purple, "Patch \u00b7 Sign \u00b7 Install",
                "Auto-patch dex and JS, verify, then install"
            ) { ShieldIcon(color = it, modifier = Modifier.size(24.dp)) }
        }

        Spacer(Modifier.height(20.dp))
        Button(
            onClick = onPickApk,
            modifier = Modifier
                .fillMaxWidth()
                .height(54.dp),
            shape = RoundedCornerShape(28.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = scheme.primary,
                contentColor = scheme.onPrimary
            )
        ) {
            Text("Select target APK / bundle", fontWeight = FontWeight.Bold, letterSpacing = 0.5.sp)
        }
        Spacer(Modifier.height(10.dp))
        Text(
            "Everything stays on your device \u00b7 .apk, .apks, .xapk",
            color = scheme.onSurfaceVariant,
            fontSize = 11.sp,
            modifier = Modifier.align(Alignment.CenterHorizontally)
        )
        Spacer(Modifier.height(20.dp))
    }
}

@Composable
private fun HeroCard() {
    val scheme = MaterialTheme.colorScheme
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(28.dp))
            .background(scheme.secondaryContainer)
            .padding(20.dp)
    ) {
        Column(Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(52.dp)
                        .clip(RoundedCornerShape(16.dp))
                        .background(scheme.primary),
                    contentAlignment = Alignment.Center
                ) {
                    Text("AP", color = scheme.onPrimary, fontWeight = FontWeight.Black, fontSize = 18.sp)
                }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        "ApkPatcher",
                        color = scheme.onSecondaryContainer,
                        fontWeight = FontWeight.Bold,
                        fontSize = 24.sp,
                        maxLines = 1
                    )
                    Text(
                        "Analyzer \u00b7 Patcher \u00b7 Signer",
                        color = scheme.onSecondaryContainer.copy(alpha = 0.75f),
                        fontSize = 13.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Spacer(Modifier.height(14.dp))
            Text(
                "Trace premium gates in APK, .apks and .xapk files \u2014\u00a0then patch, sign and install.",
                color = scheme.onSecondaryContainer.copy(alpha = 0.70f),
                fontSize = 13.sp,
                lineHeight = 18.sp
            )
            Spacer(Modifier.height(14.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                HeroMiniCard("ROOT GATE", Gold)
                HeroMiniCard("HERMES BYTECODE", Indigo)
                HeroMiniCard("AUTO-PATCHABLE", Green)
            }
        }
    }
}

@Composable
private fun HeroMiniCard(label: String, dotColor: Color, modifier: Modifier = Modifier) {
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(Color.White)
            .padding(horizontal = 10.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            Modifier
                .size(8.dp)
                .clip(RoundedCornerShape(4.dp))
                .background(dotColor)
        )
        Spacer(Modifier.width(7.dp))
        Text(
            label,
            color = Color(0xFF1B1B2F),
            fontWeight = FontWeight.Bold,
            fontSize = 10.sp,
            letterSpacing = 0.5.sp
        )
    }
}

@Composable
private fun SelectBanner(onPickApk: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(28.dp))
            .background(scheme.surfaceVariant)
            .padding(16.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(48.dp)
                .clip(RoundedCornerShape(16.dp))
                .background(scheme.primary),
            contentAlignment = Alignment.Center
        ) {
            ShieldIcon(color = scheme.onPrimary, ok = true, modifier = Modifier.size(26.dp))
        }
        Spacer(Modifier.width(14.dp))
        Column(Modifier.weight(1f)) {
            Text(
                "Patchable gates, signed and installed",
                color = scheme.onSurface,
                fontWeight = FontWeight.Bold,
                fontSize = 14.5.sp,
                lineHeight = 19.sp
            )
            Spacer(Modifier.height(2.dp))
            Text(
                "On-device only \u00b7 no uploads",
                color = scheme.onSurfaceVariant,
                fontSize = 11.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(Modifier.width(10.dp))
        Button(
            onClick = onPickApk,
            modifier = Modifier.height(42.dp),
            shape = RoundedCornerShape(21.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = scheme.primaryContainer,
                contentColor = scheme.onPrimaryContainer
            )
        ) {
            Text("Select APK", fontWeight = FontWeight.Bold, fontSize = 12.sp)
        }
    }
}

@Composable
private fun CapabilityCard(
    modifier: Modifier = Modifier,
    color: Color,
    title: String,
    subtitle: String,
    icon: @Composable (Color) -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    Column(
        modifier = modifier
            .heightIn(min = 104.dp)
            .clip(RoundedCornerShape(24.dp))
            .background(color.copy(alpha = 0.12f))
            .padding(16.dp)
    ) {
        Box(
            modifier = Modifier
                .size(48.dp)
                .clip(RoundedCornerShape(50.dp))
                .background(color.copy(alpha = 0.18f)),
            contentAlignment = Alignment.Center
        ) {
            icon(color)
        }
        Spacer(Modifier.height(12.dp))
        Text(title, color = scheme.onSurface, fontWeight = FontWeight.Bold, fontSize = 14.sp)
        Spacer(Modifier.height(3.dp))
        Text(
            subtitle,
            color = scheme.onSurfaceVariant,
            fontSize = 11.5.sp,
            lineHeight = 15.sp
        )
    }
}

@Composable
private fun ResultsContent(
    targetName: String?,
    isScanning: Boolean,
    isPatching: Boolean,
    patchStatus: String?,
    patchedApkPath: String?,
    patchReport: ApkPatcher.PatchReport?,
    errorMessage: String?,
    results: List<AnalysisResult>,
    profile: AppProfile?,
    plan: Map<String, ApkPatcher.PlannedPatch>,
    appInfo: AppInfo?,
    tamperRisks: List<TamperRisk>,
    autoSelectAll: Boolean,
    sortMode: SortMode = SortMode.CONFIDENCE,
    quickFilter: QuickFilter = QuickFilter.ALL,
    scanKey: Long,
    isHistoryView: Boolean,
    canReloadHistory: Boolean,
    onReloadHistory: () -> Unit,
    onCancelScan: () -> Unit,
    onAutoPatch: (List<AnalysisResult>) -> Unit,
    onInstall: () -> Unit,
    onReset: () -> Unit,
    onDismissError: () -> Unit
) {
    val selected = remember(scanKey) { mutableStateMapOf<String, Boolean>() }
    var query by remember(scanKey) { mutableStateOf("") }
    var typeFilter by remember(scanKey) { mutableStateOf<AnalysisResult.Type?>(null) }
    var pendingPatch by remember(scanKey) { mutableStateOf<List<AnalysisResult>?>(null) }
    val highRiskTamper = tamperRisks.any { it.severity == TamperRisk.Severity.HIGH }

    fun isSelected(r: AnalysisResult): Boolean =
        r.patchable && (selected[r.methodSignature] ?: autoSelectAll)

    val canPatch = !isHistoryView
    val selectedCount = if (canPatch) results.count { isSelected(it) } else 0
    val types = results.map { it.type }.distinct()
    val quickMatched = results.filter { r ->
        when (quickFilter) {
            QuickFilter.ALL -> true
            QuickFilter.PATCHABLE -> r.patchable
            QuickFilter.MANUAL -> !r.patchable
            QuickFilter.ROOT -> r.type == AnalysisResult.Type.ROOT_GATE
        }
    }
    val filtered = quickMatched.filter { r ->
        (typeFilter == null || r.type == typeFilter) &&
            (query.isBlank() ||
                r.location.contains(query, ignoreCase = true) ||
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

    Column(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        AppInfoCard(appInfo, targetName, results, isScanning)
        if (isHistoryView) {
            Spacer(Modifier.height(10.dp))
            HistoryNotice(canReloadHistory, onReloadHistory)
        }
        if (profile != null && profile.engine != AppProfile.Engine.ANDROID) {
            Spacer(Modifier.height(10.dp))
            ProfileBanner(profile)
            val workflow = profile.workflow
            if (workflow != null) {
                Spacer(Modifier.height(10.dp))
                EngineWorkflowCard(workflow)
            }
        }
        if (tamperRisks.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            TamperCard(tamperRisks)
        }
        Spacer(Modifier.height(12.dp))

        Row(Modifier.fillMaxWidth()) {
            Button(
                onClick = {
                    val chosen = results.filter { isSelected(it) }
                    if (highRiskTamper) pendingPatch = chosen else onAutoPatch(chosen)
                },
                enabled = canPatch && !isPatching && !isScanning && selectedCount > 0 &&
                    (profile?.dexPatchable ?: true),
                modifier = Modifier.weight(1f).height(50.dp),
                shape = RoundedCornerShape(24.dp),
                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary, contentColor = MaterialTheme.colorScheme.onPrimary)
            ) {
                Text(
                    when {
                        isPatching -> "Patching…"
                        isHistoryView -> "History view"
                        else -> "Auto-patch & sign ($selectedCount)"
                    },
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.5.sp
                )
            }
            Spacer(Modifier.width(8.dp))
            OutlinedButton(
                onClick = if (isScanning) onCancelScan else onReset,
                modifier = Modifier.height(50.dp),
                shape = RoundedCornerShape(24.dp)
            ) {
                Text(if (isScanning) "Stop" else "New", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp)
            }
        }

        if (isPatching) {
            Spacer(Modifier.height(10.dp))
            PatchProgress(patchStatus)
        }
        if (patchedApkPath != null) {
            Spacer(Modifier.height(10.dp))
            PatchedCard(patchedApkPath, onInstall)
        }
        if (patchReport != null) {
            Spacer(Modifier.height(10.dp))
            PatchReportCard(patchReport)
        }
        if (errorMessage != null) {
            Spacer(Modifier.height(10.dp))
            ErrorCard(errorMessage, onDismissError)
        }

        Spacer(Modifier.height(12.dp))
        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            modifier = Modifier.fillMaxWidth(),
            placeholder = { Text("Search class, method, evidence…", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp) },
            singleLine = true,
            shape = RoundedCornerShape(28.dp),
            textStyle = TextStyle(color = MaterialTheme.colorScheme.onSurface, fontSize = 12.5.sp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = MaterialTheme.colorScheme.primary,
                unfocusedBorderColor = Color.Transparent,
                cursorColor = MaterialTheme.colorScheme.primary,
                focusedContainerColor = MaterialTheme.colorScheme.surfaceVariant,
                unfocusedContainerColor = MaterialTheme.colorScheme.surfaceVariant
            )
        )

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
                    "Findings",
                    color = MaterialTheme.colorScheme.onSurface,
                    fontWeight = FontWeight.Bold,
                    fontSize = 22.sp
                )
                Text(
                    if (isScanning) {
                        "Tracing call graph · ${results.size} found · sorted by ${sortMode.label()}"
                    } else {
                        "${filtered.size} of ${results.size} · sorted by ${sortMode.label()}"
                    },
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 12.sp
                )
            }
            TextButton(onClick = if (isScanning) onCancelScan else onReset) {
                Text(
                    if (isScanning) "+ Stop scan" else "+ New scan",
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.sp
                )
            }
        }
        Spacer(Modifier.height(8.dp))

        LazyColumn(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            items(filtered) { r ->
                ResultCard(
                    r = r,
                    plan = plan[r.methodSignature],
                    selected = isSelected(r),
                    onToggleSelect = if (r.patchable && canPatch) {
                        { selected[r.methodSignature] = !isSelected(r) }
                    } else {
                        null
                    }
                )
            }
            if (filtered.isEmpty()) {
                item {
                    Text(
                        when {
                            isScanning -> "Tracing call graph…"
                            results.isEmpty() -> "No premium gate findings were detected in this scan."
                            else -> "No findings match the current search or filter."
                        },
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 12.sp,
                        modifier = Modifier.fillMaxWidth().padding(vertical = 20.dp),
                        textAlign = TextAlign.Center
                    )
                }
            }
            item { Spacer(Modifier.height(16.dp)) }
        }
    }

    pendingPatch?.let { chosen ->
        TamperWarningDialog(
            risks = tamperRisks,
            onConfirm = {
                pendingPatch = null
                onAutoPatch(chosen)
            },
            onDismiss = { pendingPatch = null }
        )
    }
}

@Composable
private fun FilterChipBox(label: String, color: Color, active: Boolean, onClick: () -> Unit) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(50.dp))
            .background(if (active) color.copy(alpha = 0.22f) else MaterialTheme.colorScheme.surfaceVariant)
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 7.dp)
    ) {
        Text(
            label,
            color = if (active) color else MaterialTheme.colorScheme.onSurfaceVariant,
            fontWeight = FontWeight.Bold,
            fontSize = 10.sp,
            letterSpacing = 0.5.sp
        )
    }
}

@Composable
private fun HistoryNotice(canReload: Boolean, onReload: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = Orange.copy(alpha = 0.10f))
    ) {
        Column(Modifier.fillMaxWidth().padding(12.dp)) {
            Text(
                "HISTORY VIEW · The APK is not loaded. Reload it to auto-patch, or tap NEW and select a file.",
                color = Orange,
                fontSize = 11.5.sp
            )
            Spacer(Modifier.height(8.dp))
            if (canReload) {
                Button(
                    onClick = onReload,
                    modifier = Modifier.fillMaxWidth().height(42.dp),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = Orange,
                        contentColor = Color(0xFF1A0E00)
                    )
                ) {
                    Text("Reload APK & scan", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                }
            } else {
                Text(
                    "No saved file link for this scan — tap NEW and select it again.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 10.5.sp
                )
            }
        }
    }
}

@Composable
private fun ProfileBanner(profile: AppProfile) {
    val accent = if (profile.dexPatchable) Teal else Orange
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = accent.copy(alpha = 0.10f))
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "Engine",
                    color = accent,
                    fontWeight = FontWeight.Bold,
                    fontSize = 10.sp,
                    letterSpacing = 1.sp
                )
                Spacer(Modifier.weight(1f))
                Text(
                    profile.label.uppercase(),
                    color = accent,
                    fontWeight = FontWeight.Bold,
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

@Composable
private fun EngineWorkflowCard(workflow: EngineWorkflow) {
    val accent = Teal
    val clipboard = LocalClipboardManager.current

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Text(
                "Engine workflow",
                color = accent,
                fontWeight = FontWeight.Bold,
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
                        fontWeight = FontWeight.Bold,
                        fontSize = 11.5.sp
                    )
                    Text(
                        file.path,
                        color = accent,
                        fontFamily = FontFamily.Monospace,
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
                        "Commands",
                        color = accent,
                        fontWeight = FontWeight.Bold,
                        fontSize = 10.sp,
                        letterSpacing = 1.sp
                    )
                    Spacer(Modifier.weight(1f))
                    TextButton(
                        onClick = {
                            clipboard.setText(AnnotatedString(workflow.commands.joinToString("\n")))
                        }
                    ) {
                        Text("Copy", color = accent, fontWeight = FontWeight.Bold, fontSize = 10.5.sp)
                    }
                }
                workflow.commands.forEach { command ->
                    Box(
                        Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(MaterialTheme.colorScheme.surface)
                            .padding(horizontal = 10.dp, vertical = 8.dp)
                    ) {
                        Text(
                            "$ $command",
                            color = MaterialTheme.colorScheme.onSurface,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.5.sp
                        )
                    }
                    Spacer(Modifier.height(4.dp))
                }
            }

            if (workflow.steps.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                Text(
                    "Steps",
                    color = accent,
                    fontWeight = FontWeight.Bold,
                    fontSize = 10.sp,
                    letterSpacing = 1.sp
                )
                workflow.steps.forEachIndexed { index, step ->
                    Spacer(Modifier.height(5.dp))
                    Row {
                        Text(
                            "${index + 1}.",
                            color = accent,
                            fontWeight = FontWeight.Bold,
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

@Composable
private fun PatchProgress(status: String?) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.primary)
            Spacer(Modifier.width(12.dp))
            Text(status ?: "Working…", color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
        }
    }
}

@Composable
private fun PatchedCard(path: String, onInstall: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Text(
                "Patched APK ready",
                color = Gold,
                fontWeight = FontWeight.Bold,
                fontSize = 12.sp,
                letterSpacing = 0.5.sp
            )
            Spacer(Modifier.height(4.dp))
            Text(
                path,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.5.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(10.dp))
            Button(
                onClick = onInstall,
                modifier = Modifier.fillMaxWidth().height(46.dp),
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(containerColor = Gold, contentColor = Color(0xFF1A1400))
            ) {
                Text("Install patched APK", fontWeight = FontWeight.Bold, fontSize = 13.sp)
            }
            Spacer(Modifier.height(6.dp))
            Text("Uninstall the original app first (different signature).", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp)
        }
    }
}

@Composable
private fun ErrorCard(message: String, onDismiss: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Text("Error", color = Red, fontWeight = FontWeight.Bold, fontSize = 12.sp)
            Spacer(Modifier.height(4.dp))
            Text(message, color = MaterialTheme.colorScheme.onSurface, fontSize = 12.sp)
            TextButton(onClick = onDismiss, modifier = Modifier.align(Alignment.End)) {
                Text("Dismiss", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
            }
        }
    }
}

@Composable
private fun ResultCard(
    r: AnalysisResult,
    plan: ApkPatcher.PlannedPatch? = null,
    selected: Boolean = true,
    onToggleSelect: (() -> Unit)? = null
) {
    var expanded by remember(r.methodSignature) { mutableStateOf(false) }
    val color = typeColor(r.type)
    val clipboard = LocalClipboardManager.current

    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, color.copy(alpha = 0.30f)),
        colors = CardDefaults.outlinedCardColors(containerColor = color.copy(alpha = 0.06f))
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                TypeBadge(r.type, color)
                Spacer(Modifier.weight(1f))
                Text("${r.confidence}%", color = color, fontWeight = FontWeight.Bold, fontSize = 13.sp)
            }

            if (r.patchable && onToggleSelect != null) {
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .clickable { onToggleSelect() },
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Checkbox(
                        checked = selected,
                        onCheckedChange = { onToggleSelect() },
                        modifier = Modifier.size(24.dp),
                        colors = CheckboxDefaults.colors(
                            checkedColor = color,
                            uncheckedColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            checkmarkColor = Color(0xFF04121A)
                        )
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        if (selected) "Included in auto-patch" else "Excluded — tap to include",
                        color = if (selected) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 11.5.sp
                    )
                }
            }

            Spacer(Modifier.height(10.dp))
            Text(
                r.location,
                color = MaterialTheme.colorScheme.onSurface,
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(6.dp))
            Text(
                r.description,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 12.5.sp,
                lineHeight = 17.sp,
                maxLines = if (expanded) Int.MAX_VALUE else 3,
                overflow = TextOverflow.Ellipsis
            )

            Spacer(Modifier.height(10.dp))
            LinearProgressIndicator(
                progress = r.confidence / 100f,
                modifier = Modifier.fillMaxWidth().height(3.dp).clip(RoundedCornerShape(2.dp)),
                color = color,
                trackColor = color.copy(alpha = 0.15f)
            )

            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier.fillMaxWidth().clickable { expanded = !expanded },
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    when {
                        expanded -> "Hide patch steps"
                        r.patchable -> "How to patch"
                        else -> "Manual patch steps"
                    },
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.5.sp
                )
                Spacer(Modifier.weight(1f))
                Text(if (expanded) "▲" else "▼", color = MaterialTheme.colorScheme.primary, fontSize = 11.sp)
            }

            if (expanded) {
                Spacer(Modifier.height(10.dp))

                if (plan != null) {
                    val pColor = if (plan.applicable) Green else Red
                    Box(
                        Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(pColor.copy(alpha = 0.10f))
                            .padding(10.dp)
                    ) {
                        Column {
                            Text(
                                if (plan.applicable) "Planned patch · ${plan.strategy.name}" else "Manual patch only",
                                color = pColor,
                                fontWeight = FontWeight.Bold,
                                fontSize = 10.sp,
                                letterSpacing = 0.5.sp
                            )
                            Spacer(Modifier.height(3.dp))
                            Text(
                                plan.detail,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.5.sp
                            )
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                }

                if (r.evidence.isNotEmpty()) {
                    Text(
                        "Evidence",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontWeight = FontWeight.Bold,
                        fontSize = 10.sp,
                        letterSpacing = 1.sp
                    )
                    Spacer(Modifier.height(6.dp))
                    r.evidence.forEach { e ->
                        Box(
                            Modifier
                                .fillMaxWidth()
                                .padding(bottom = 4.dp)
                                .clip(RoundedCornerShape(6.dp))
                                .background(color.copy(alpha = 0.10f))
                                .padding(horizontal = 8.dp, vertical = 5.dp)
                        ) {
                            Text(
                                e,
                                color = color,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.5.sp,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Text(
                        "Patch steps",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontWeight = FontWeight.Bold,
                        fontSize = 10.sp,
                        letterSpacing = 1.sp
                    )
                    Spacer(Modifier.height(6.dp))
                }

                r.steps.forEachIndexed { index, step ->
                    Row(Modifier.fillMaxWidth().padding(bottom = 6.dp)) {
                        Text(
                            "${index + 1}.",
                            color = MaterialTheme.colorScheme.primary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.5.sp,
                            modifier = Modifier.width(22.dp)
                        )
                        Text(step, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
                    }
                }
                if (r.patchHint.isNotBlank()) {
                    Spacer(Modifier.height(4.dp))
                    Box(
                        Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant)
                    ) {
                        Text(
                            r.patchHint,
                            color = MaterialTheme.colorScheme.primary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                }

                TextButton(onClick = { clipboard.setText(AnnotatedString(copyText(r))) }) {
                    Text(
                        "Copy steps",
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 11.5.sp
                    )
                }
            }
        }
    }
}

private fun copyText(r: AnalysisResult): String = buildString {
    appendLine("${r.type} · ${r.confidence}% · ${r.location}")
    appendLine(r.description)
    if (r.evidence.isNotEmpty()) {
        appendLine("Evidence: " + r.evidence.joinToString("; "))
    }
    r.steps.forEachIndexed { i, s -> appendLine("${i + 1}. $s") }
    if (r.patchHint.isNotBlank()) {
        appendLine("Hint: ${r.patchHint}")
    }
}

private fun workflowSizeLabel(bytes: Long): String {
    if (bytes <= 0L) return ""
    val kb = bytes / 1024.0
    return if (kb >= 1024.0) {
        val mb = kb / 1024.0
        val whole = mb.toLong()
        val tenth = ((mb - whole) * 10).toInt().coerceIn(0, 9)
        "$whole.$tenth MB"
    } else {
        "${kb.toLong().coerceAtLeast(1)} KB"
    }
}

@Composable
private fun TypeBadge(type: AnalysisResult.Type, color: Color) {
    Box(
        Modifier
            .clip(RoundedCornerShape(50.dp))
            .background(color.copy(alpha = 0.14f))
            .padding(horizontal = 10.dp, vertical = 4.dp)
    ) {
        Text(
            typeLabel(type),
            color = color,
            fontWeight = FontWeight.Bold,
            fontSize = 10.sp,
            letterSpacing = 0.5.sp
        )
    }
}

private fun typeLabel(type: AnalysisResult.Type): String = when (type) {
    AnalysisResult.Type.ROOT_GATE -> "ROOT GATE"
    AnalysisResult.Type.BILLING_GATE -> "BILLING GATE"
    AnalysisResult.Type.PREF_GATE -> "PREFS GATE"
    AnalysisResult.Type.NETWORK_VERIFY -> "NETWORK CHECK"
    AnalysisResult.Type.FLAG_TOGGLE -> "FLAG TOGGLE"
    AnalysisResult.Type.BRANCH_GATE -> "BRANCH GATE"
    AnalysisResult.Type.OBSCURED_LOGIC -> "OBFUSCATED"
    AnalysisResult.Type.PREMIUM_CHECK -> "PREMIUM CHECK"
    AnalysisResult.Type.LICENSE_GATE -> "LICENSE GATE"
    AnalysisResult.Type.COROUTINE_GATE -> "COROUTINES / FLOW"
    AnalysisResult.Type.ENCRYPTED_CONFIG -> "ENCRYPTED CONFIG"
    AnalysisResult.Type.WEB_GATE -> "WEB / JS GATE"
    AnalysisResult.Type.HERMES_GATE -> "HERMES BYTECODE"
    AnalysisResult.Type.NATIVE_GATE -> "NATIVE GATE"
    AnalysisResult.Type.RESOURCE_GATE -> "PAYWALL COPY"
    AnalysisResult.Type.UNITY_METADATA -> "UNITY METADATA"
    AnalysisResult.Type.FLUTTER_SNAPSHOT -> "FLUTTER DART"
    AnalysisResult.Type.XAMARIN_ASSEMBLY -> "XAMARIN .NET"
    AnalysisResult.Type.GODOT_SCRIPT -> "GODOT PCK"
    AnalysisResult.Type.UNREAL_PAK -> "UNREAL PAK"
}

private fun typeColor(type: AnalysisResult.Type): Color = when (type) {
    AnalysisResult.Type.ROOT_GATE -> Gold
    AnalysisResult.Type.BILLING_GATE -> Purple
    AnalysisResult.Type.PREF_GATE -> Teal
    AnalysisResult.Type.NETWORK_VERIFY -> Red
    AnalysisResult.Type.FLAG_TOGGLE -> Green
    AnalysisResult.Type.BRANCH_GATE -> Blue
    AnalysisResult.Type.OBSCURED_LOGIC -> Orange
    AnalysisResult.Type.PREMIUM_CHECK -> Accent
    AnalysisResult.Type.LICENSE_GATE -> Blue
    AnalysisResult.Type.COROUTINE_GATE -> Teal
    AnalysisResult.Type.ENCRYPTED_CONFIG -> Orange
    AnalysisResult.Type.WEB_GATE -> Pink
    AnalysisResult.Type.HERMES_GATE -> Indigo
    AnalysisResult.Type.NATIVE_GATE -> Purple
    AnalysisResult.Type.RESOURCE_GATE -> Gold
    AnalysisResult.Type.UNITY_METADATA -> Green
    AnalysisResult.Type.FLUTTER_SNAPSHOT -> Blue
    AnalysisResult.Type.XAMARIN_ASSEMBLY -> Teal
    AnalysisResult.Type.GODOT_SCRIPT -> Orange
    AnalysisResult.Type.UNREAL_PAK -> Lime
}
