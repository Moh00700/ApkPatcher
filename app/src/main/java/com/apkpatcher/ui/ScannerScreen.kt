package com.apkpatcher.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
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
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInParent
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.apkpatcher.R
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.AppInfo
import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.analyzer.EngineWorkflow
import com.apkpatcher.analyzer.TamperRisk
import com.apkpatcher.analyzer.decodeAppIcon
import com.apkpatcher.data.local.ScanRecord
import com.apkpatcher.patcher.ApkPatcher
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.flow.first

@Composable
fun ScannerScreen(
    targetName: String?,
    isImporting: Boolean = false,
    isScanning: Boolean,
    hasScanned: Boolean = false,
    renameLabel: String = "",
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
    themeMode: ThemeMode = ThemeMode.CYBER,
    onThemeModeChange: (ThemeMode) -> Unit = {},
    onPickApk: () -> Unit,
    onScan: () -> Unit = {},
    onCancelScan: () -> Unit,
    onRenameLabelChange: (String) -> Unit = {},
    onAutoPatch: (List<AnalysisResult>, String?) -> Unit,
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

    var currentTab by remember { mutableStateOf(BottomTab.START) }
    var findSignal by remember { mutableStateOf(0) }
    var pendingPatch by remember(scanKey) { mutableStateOf<List<AnalysisResult>?>(null) }
    var pendingRename by remember(scanKey) { mutableStateOf<String?>(null) }
    val selected = remember(scanKey) { mutableStateMapOf<String, Boolean>() }

    fun isChosen(r: AnalysisResult): Boolean =
        r.patchable && (selected[r.methodSignature] ?: autoSelectAll)

    val requestPatch: (List<AnalysisResult>) -> Unit = { chosen ->
        val currentLabel = appInfo?.label?.takeIf { it.isNotBlank() } ?: targetName
        val newName = renameLabel.trim().takeIf { it.isNotEmpty() && it != currentLabel }
        if (chosen.isNotEmpty() || newName != null) {
            if (tamperRisks.any { it.severity == TamperRisk.Severity.HIGH }) {
                pendingPatch = chosen
                pendingRename = newName
            } else {
                onAutoPatch(chosen, newName)
            }
        }
    }

    val hasLoaded = targetName != null || results.isNotEmpty() || isScanning || isImporting ||
        isHistoryView || appInfo != null || profile != null || tamperRisks.isNotEmpty() ||
        patchReport != null || patchedApkPath != null
    val noScan = !hasLoaded

    LaunchedEffect(isScanning) {
        if (isScanning) {
            currentTab = BottomTab.SCAN
            showSettings = false
            showHistory = false
        }
    }
    LaunchedEffect(isHistoryView) {
        if (isHistoryView) {
            currentTab = BottomTab.SCAN
            showSettings = false
            showHistory = false
        }
    }

    val resetToStart: () -> Unit = {
        showHistory = false
        showSettings = false
        currentTab = BottomTab.START
        onReset()
    }

    BackHandler(
        enabled = showSettings || showHistory || currentTab != BottomTab.START
    ) {
        when {
            showHistory -> showHistory = false
            showSettings -> showSettings = false
            currentTab != BottomTab.START -> currentTab = BottomTab.START
        }
    }

    val selectedTab = if (showSettings) BottomTab.SETTINGS else currentTab

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        bottomBar = {
            BottomNav(
                selected = selectedTab,
                onStart = {
                    showHistory = false
                    showSettings = false
                    currentTab = BottomTab.START
                },
                onScanTab = {
                    showHistory = false
                    showSettings = false
                    currentTab = BottomTab.SCAN
                    findSignal++
                },
                onPatch = {
                    showHistory = false
                    showSettings = false
                    currentTab = BottomTab.PATCH
                },
                onSettings = {
                    showHistory = false
                    showSettings = true
                }
            )
        }
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            ConfettiBackground(Modifier.fillMaxSize())
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .background(Color.Transparent)
            ) {
                BrandingHeader(
                    tamperRisks = tamperRisks,
                    hasHistory = history.isNotEmpty(),
                    onOpenHistory = { showHistory = true }
                )
                when {
                    showSettings -> SettingsContent(
                        autoSelectAll = autoSelectAll,
                        saveHistory = saveHistory,
                        appVersion = appVersion,
                        themeMode = themeMode,
                        onThemeModeChange = onThemeModeChange,
                        onAutoSelectAllChange = onAutoSelectAllChange,
                        onSaveHistoryChange = onSaveHistoryChange,
                        onOpenInstallSettings = onOpenInstallSettings
                    )
                    currentTab == BottomTab.START -> StartContent(
                        targetName = targetName,
                        isImporting = isImporting,
                        isScanning = isScanning,
                        hasScanned = hasScanned,
                        errorMessage = errorMessage,
                        appInfo = appInfo,
                        results = results,
                        profile = profile,
                        tamperRisks = tamperRisks,
                        isHistoryView = isHistoryView,
                        history = history,
                        onPickApk = onPickApk,
                        onDismissError = onDismissError,
                        onOpenCurrent = { currentTab = BottomTab.SCAN },
                        onOpenHistoryRecord = onOpenHistoryRecord,
                        onOpenHistoryList = { showHistory = true }
                    )
                    currentTab == BottomTab.PATCH -> if (noScan) {
                        NoScanContent(
                            title = "Nothing to patch yet",
                            message = "Import an APK first, then scan it and choose which findings to rewrite.",
                            onPickApk = onPickApk,
                            onOpenStart = { currentTab = BottomTab.START },
                            errorMessage = errorMessage,
                            onDismissError = onDismissError
                        )
                    } else {
                        PatchContent(
                            results = results,
                            plan = plan,
                            selected = selected,
                            autoSelectAll = autoSelectAll,
                            profile = profile,
                            appInfo = appInfo,
                            targetName = targetName,
                            isImporting = isImporting,
                            isScanning = isScanning,
                            hasScanned = hasScanned,
                            renameLabel = renameLabel,
                            isPatching = isPatching,
                            patchStatus = patchStatus,
                            patchedApkPath = patchedApkPath,
                            patchReport = patchReport,
                            errorMessage = errorMessage,
                            isHistoryView = isHistoryView,
                            onRenameLabelChange = onRenameLabelChange,
                            onToggleSelect = { r -> selected[r.methodSignature] = !isChosen(r) },
                            onSelectAll = { include ->
                                results.forEach { r ->
                                    if (r.patchable) selected[r.methodSignature] = include
                                }
                            },
                            onRequestPatch = requestPatch,
                            onInstall = onInstall,
                            onCancelScan = onCancelScan,
                            onReset = resetToStart,
                            onDismissError = onDismissError,
                            onOpenScan = {
                                currentTab = BottomTab.SCAN
                                findSignal++
                            }
                        )
                    }
                    noScan -> NoScanContent(
                        title = "No app loaded",
                        message = "Import an APK or bundle to load its info, then scan for premium gate findings.",
                        onPickApk = onPickApk,
                        onOpenStart = { currentTab = BottomTab.START },
                        errorMessage = errorMessage,
                        onDismissError = onDismissError
                    )
                    else -> ResultsContent(
                        targetName = targetName,
                        hasApp = hasLoaded,
                        isImporting = isImporting,
                        isScanning = isScanning,
                        hasScanned = hasScanned,
                        errorMessage = errorMessage,
                        results = results,
                        profile = profile,
                        plan = plan,
                        appInfo = appInfo,
                        tamperRisks = tamperRisks,
                        autoSelectAll = autoSelectAll,
                        selected = selected,
                        sortMode = sortMode,
                        quickFilter = quickFilter,
                        onCycleSort = { sortMode = sortMode.next() },
                        onCycleFilter = { quickFilter = quickFilter.next() },
                        scanKey = scanKey,
                        findSignal = findSignal,
                        isHistoryView = isHistoryView,
                        canReloadHistory = canReloadHistory,
                        onReloadHistory = onReloadHistory,
                        onPickApk = onPickApk,
                        onScan = onScan,
                        onCancelScan = onCancelScan,
                        onToggleSelect = { r -> selected[r.methodSignature] = !isChosen(r) },
                        onOpenPatch = { currentTab = BottomTab.PATCH },
                        onReset = resetToStart,
                        onDismissError = onDismissError
                    )
                }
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

    pendingPatch?.let { chosen ->
        TamperWarningDialog(
            risks = tamperRisks,
            onConfirm = {
                pendingPatch = null
                onAutoPatch(chosen, pendingRename)
                pendingRename = null
            },
            onDismiss = {
                pendingPatch = null
                pendingRename = null
            }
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
    QuickFilter.ROOT -> "ROOT"
}

@Composable
private fun BrandingHeader(
    tamperRisks: List<TamperRisk>,
    hasHistory: Boolean,
    onOpenHistory: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val highRisk = tamperRisks.any { it.severity == TamperRisk.Severity.HIGH }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 14.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Box(Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.align(Alignment.Center),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(RoundedCornerShape(14.dp))
                ) {
                    Image(
                        painter = painterResource(R.drawable.ic_launcher_background),
                        contentDescription = null,
                        modifier = Modifier.fillMaxSize()
                    )
                    Image(
                        painter = painterResource(R.drawable.ic_launcher_foreground),
                        contentDescription = null,
                        modifier = Modifier.fillMaxSize()
                    )
                }
                Spacer(Modifier.width(10.dp))
                Row(verticalAlignment = Alignment.Bottom) {
                    Text("Apk", color = scheme.primary, fontWeight = FontWeight.Black, fontSize = 28.sp)
                    Text("Patcher", color = scheme.onSurface, fontWeight = FontWeight.Black, fontSize = 28.sp)
                }
            }
            if (hasHistory) {
                CircleIconButton(
                    onClick = onOpenHistory,
                    modifier = Modifier.align(Alignment.CenterEnd)
                ) {
                    ClockIcon(color = scheme.onSurfaceVariant, modifier = Modifier.size(20.dp))
                }
            }
        }
        Spacer(Modifier.height(6.dp))
        Text(
            "Patch premium gates in apps you own.",
            color = scheme.onSurfaceVariant,
            fontSize = 13.5.sp
        )
        if (highRisk) {
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier
                    .clip(RoundedCornerShape(50.dp))
                    .background(scheme.errorContainer)
                    .padding(horizontal = 12.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                ShieldIcon(color = scheme.onErrorContainer, ok = false, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text(
                    "Tamper risk detected",
                    color = scheme.onErrorContainer,
                    fontWeight = FontWeight.Bold,
                    fontSize = 11.5.sp
                )
            }
        }
    }
}

@Composable
fun SectionLabel(text: String) {
    Text(
        text.uppercase(),
        color = MaterialTheme.colorScheme.primary,
        fontWeight = FontWeight.Bold,
        fontSize = 12.5.sp,
        letterSpacing = 1.2.sp
    )
}

@Composable
private fun CircleIconButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit
) {
    Box(
        modifier = modifier
            .size(44.dp)
            .clip(RoundedCornerShape(50.dp))
            .background(MaterialTheme.colorScheme.surfaceVariant)
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        content()
    }
}

private enum class BottomTab { START, SCAN, PATCH, SETTINGS }

@Composable
private fun BottomNav(
    selected: BottomTab,
    onStart: () -> Unit,
    onScanTab: () -> Unit,
    onPatch: () -> Unit,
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
                .shadow(10.dp, RoundedCornerShape(36.dp))
                .clip(RoundedCornerShape(36.dp))
                .background(scheme.surfaceVariant)
                .border(1.dp, scheme.outline.copy(alpha = 0.55f), RoundedCornerShape(36.dp))
                .padding(horizontal = 8.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            BottomNavItem(
                modifier = Modifier.weight(1f),
                tab = BottomTab.START,
                selectedTab = selected,
                label = "Start",
                onClick = onStart
            ) { color -> HomeIcon(color = color, modifier = Modifier.size(23.dp)) }
            BottomNavItem(
                modifier = Modifier.weight(1f),
                tab = BottomTab.SCAN,
                selectedTab = selected,
                label = "Scan",
                onClick = onScanTab
            ) { color -> SearchIcon(color = color, modifier = Modifier.size(23.dp)) }
            BottomNavItem(
                modifier = Modifier.weight(1f),
                tab = BottomTab.PATCH,
                selectedTab = selected,
                label = "Patch",
                onClick = onPatch
            ) { color -> WrenchIcon(color = color, modifier = Modifier.size(23.dp)) }
            BottomNavItem(
                modifier = Modifier.weight(1f),
                tab = BottomTab.SETTINGS,
                selectedTab = selected,
                label = "Settings",
                onClick = onSettings
            ) { color -> GearIcon(color = color, modifier = Modifier.size(23.dp)) }
        }
    }
}

@Composable
private fun BottomNavItem(
    modifier: Modifier = Modifier,
    tab: BottomTab,
    selectedTab: BottomTab,
    label: String,
    onClick: () -> Unit,
    icon: @Composable (Color) -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val selected = tab == selectedTab
    Column(
        modifier = modifier
            .clickable(onClick = onClick)
            .padding(vertical = 4.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Box(
            Modifier
                .width(56.dp)
                .height(34.dp)
                .clip(RoundedCornerShape(17.dp))
                .background(if (selected) scheme.primaryContainer else Color.Transparent),
            contentAlignment = Alignment.Center
        ) {
            icon(if (selected) scheme.primary else scheme.onSurfaceVariant)
        }
        Spacer(Modifier.height(5.dp))
        Text(
            label,
            color = if (selected) scheme.onSurface else scheme.onSurfaceVariant,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
            fontSize = 12.sp
        )
    }
}

@Composable
private fun StartContent(
    targetName: String?,
    isImporting: Boolean,
    isScanning: Boolean,
    hasScanned: Boolean,
    errorMessage: String?,
    appInfo: AppInfo?,
    results: List<AnalysisResult>,
    profile: AppProfile?,
    tamperRisks: List<TamperRisk>,
    isHistoryView: Boolean,
    history: List<ScanRecord>,
    onPickApk: () -> Unit,
    onDismissError: () -> Unit,
    onOpenCurrent: () -> Unit,
    onOpenHistoryRecord: (ScanRecord) -> Unit,
    onOpenHistoryList: () -> Unit
) {
    val hasCurrent = targetName != null || appInfo != null || results.isNotEmpty() ||
        isImporting || isScanning || isHistoryView
    val latest = history.firstOrNull()
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 4.dp)
    ) {
        ImportCard(onPickApk = onPickApk)
        if (errorMessage != null) {
            Spacer(Modifier.height(10.dp))
            ErrorCard(errorMessage, onDismissError)
        }
        Spacer(Modifier.height(16.dp))
        LoadedFilesCard(
            history = history,
            onOpen = onOpenHistoryRecord,
            onViewAll = onOpenHistoryList
        )
        Spacer(Modifier.height(14.dp))
        LoadedAppInfoCard(
            targetName = targetName,
            isImporting = isImporting,
            isScanning = isScanning,
            hasScanned = hasScanned,
            appInfo = appInfo,
            results = results,
            profile = profile,
            tamperRisks = tamperRisks,
            isHistoryView = isHistoryView,
            hasCurrent = hasCurrent,
            latest = latest,
            onOpenCurrent = onOpenCurrent,
            onOpenHistory = onOpenHistoryRecord
        )
        Spacer(Modifier.height(22.dp))
        SectionLabel("What it does")
        Spacer(Modifier.height(10.dp))
        CapabilitiesCard()
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun NoScanContent(
    title: String,
    message: String,
    onPickApk: () -> Unit,
    onOpenStart: () -> Unit,
    errorMessage: String? = null,
    onDismissError: () -> Unit = {}
) {
    val scheme = MaterialTheme.colorScheme
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 8.dp)
    ) {
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(28.dp),
            border = BorderStroke(1.dp, scheme.outline.copy(alpha = 0.55f)),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(18.dp)) {
                Text(
                    title,
                    color = scheme.onSurface,
                    fontWeight = FontWeight.Bold,
                    fontSize = 20.sp
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    message,
                    color = scheme.onSurfaceVariant,
                    fontSize = 13.5.sp,
                    lineHeight = 19.sp
                )
                Spacer(Modifier.height(16.dp))
                Button(
                    onClick = onPickApk,
                    modifier = Modifier.fillMaxWidth().height(52.dp),
                    shape = RoundedCornerShape(26.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = scheme.primary,
                        contentColor = scheme.onPrimary
                    )
                ) {
                    Text("Choose APK or bundle", fontWeight = FontWeight.Bold, fontSize = 14.sp)
                }
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = onOpenStart,
                    modifier = Modifier.fillMaxWidth().height(46.dp),
                    shape = RoundedCornerShape(23.dp)
                ) {
                    Text(
                        "Go to Start",
                        color = scheme.onSurfaceVariant,
                        fontWeight = FontWeight.Bold,
                        fontSize = 12.5.sp
                    )
                }
                if (errorMessage != null) {
                    Spacer(Modifier.height(12.dp))
                    ErrorCard(errorMessage, onDismissError)
                }
            }
        }
    }
}

@Composable
private fun ImportCard(onPickApk: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(28.dp),
        border = BorderStroke(1.dp, scheme.outline.copy(alpha = 0.55f)),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(18.dp)) {
            Text(
                "Import from APK",
                color = scheme.onSurface,
                fontWeight = FontWeight.Bold,
                fontSize = 20.sp
            )
            Spacer(Modifier.height(6.dp))
            Text(
                "Pick the app's .apk, .apks, .xapk or .apkm. Its app info loads first; then scan it for premium gates.",
                color = scheme.onSurfaceVariant,
                fontSize = 13.5.sp,
                lineHeight = 19.sp
            )
            Spacer(Modifier.height(16.dp))
            Button(
                onClick = onPickApk,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(54.dp),
                shape = RoundedCornerShape(27.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = scheme.primary,
                    contentColor = scheme.onPrimary
                )
            ) {
                Text("Choose APK or bundle", fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
            }
        }
    }
}

@Composable
private fun LoadedFilesCard(
    history: List<ScanRecord>,
    onOpen: (ScanRecord) -> Unit,
    onViewAll: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(28.dp),
        border = BorderStroke(1.dp, scheme.outline.copy(alpha = 0.55f)),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "Loaded files",
                    color = scheme.primary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.sp,
                    letterSpacing = 1.sp,
                    modifier = Modifier.weight(1f)
                )
                if (history.isNotEmpty()) {
                    TextButton(onClick = onViewAll) {
                        Text(
                            if (history.size > 4) "View all (${history.size})" else "History",
                            color = scheme.primary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 11.5.sp
                        )
                    }
                }
            }
            if (history.isEmpty()) {
                Spacer(Modifier.height(4.dp))
                Text(
                    "Saved scans will appear here after you scan an APK.",
                    color = scheme.onSurfaceVariant,
                    fontSize = 12.sp
                )
            } else {
                Spacer(Modifier.height(4.dp))
                history.take(4).forEachIndexed { index, rec ->
                    if (index > 0) {
                        Box(
                            Modifier
                                .fillMaxWidth()
                                .padding(vertical = 2.dp)
                                .height(1.dp)
                                .background(scheme.outline.copy(alpha = 0.35f))
                        )
                    }
                    LoadedFileRow(rec = rec, onOpen = { onOpen(rec) })
                }
            }
        }
    }
}

@Composable
private fun LoadedFileRow(rec: ScanRecord, onOpen: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    val iconBitmap = remember(rec.iconPng) { decodeAppIcon(rec.iconPng)?.asImageBitmap() }
    val title = rec.appLabel?.takeIf { it.isNotBlank() } ?: rec.fileName
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onOpen)
            .padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (iconBitmap != null) {
            Image(
                bitmap = iconBitmap,
                contentDescription = null,
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(12.dp)),
                contentScale = ContentScale.Crop
            )
        } else {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(scheme.primaryContainer),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    title.take(1).uppercase(Locale.getDefault()),
                    color = scheme.primary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.sp
                )
            }
        }
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Text(
                title,
                color = scheme.onSurface,
                fontWeight = FontWeight.Bold,
                fontSize = 13.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            val sub = listOfNotNull(
                rec.packageName,
                rec.versionName?.let { "v$it" }
            ).joinToString(" · ")
            if (sub.isNotBlank()) {
                Text(
                    sub,
                    color = scheme.onSurfaceVariant,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(Modifier.height(2.dp))
            Text(
                "${rec.findingCount} findings · ${rec.patchableCount} patchable · ${formatSavedTime(rec.scannedAt)}",
                color = scheme.onSurfaceVariant,
                fontSize = 10.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(Modifier.width(8.dp))
        OutlinedButton(
            onClick = onOpen,
            modifier = Modifier.height(34.dp),
            shape = RoundedCornerShape(17.dp),
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp)
        ) {
            Text("Open", color = scheme.primary, fontWeight = FontWeight.Bold, fontSize = 11.5.sp)
        }
    }
}

@Composable
private fun LoadedAppInfoCard(
    targetName: String?,
    isImporting: Boolean,
    isScanning: Boolean,
    hasScanned: Boolean,
    appInfo: AppInfo?,
    results: List<AnalysisResult>,
    profile: AppProfile?,
    tamperRisks: List<TamperRisk>,
    isHistoryView: Boolean,
    hasCurrent: Boolean,
    latest: ScanRecord?,
    onOpenCurrent: () -> Unit,
    onOpenHistory: (ScanRecord) -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val showCurrent = hasCurrent || isImporting
    val record = if (showCurrent) null else latest
    val title = when {
        isImporting -> targetName?.takeIf { it.isNotBlank() } ?: "Loading APK info\u2026"
        hasCurrent -> appInfo?.label?.takeIf { it.isNotBlank() }
            ?: targetName
            ?: if (isScanning) "Scanning APK\u2026" else "Loaded APK"
        record != null -> record.appLabel?.takeIf { it.isNotBlank() } ?: record.fileName
        else -> "No app loaded yet"
    }
    val iconBitmap = remember(showCurrent, appInfo?.icon, record?.iconPng) {
        (if (showCurrent) appInfo?.icon else decodeAppIcon(record?.iconPng))?.asImageBitmap()
    }
    val canOpen = !isImporting && (hasCurrent || record != null)
    val packageName = if (showCurrent) appInfo?.packageName else record?.packageName
    val versionName = if (showCurrent) appInfo?.versionName else record?.versionName
    val versionCode = if (showCurrent) appInfo?.versionCode else record?.versionCode
    val versionText = versionName?.let { v ->
        versionCode?.let { c -> "v$v ($c)" } ?: "v$v"
    }
    val minSdk = appInfo?.minSdk?.toString() ?: "?"
    val targetSdk = appInfo?.targetSdk?.toString() ?: "?"
    val apiText = if (showCurrent && (appInfo?.minSdk != null || appInfo?.targetSdk != null)) {
        "SDK $minSdk\u2192$targetSdk"
    } else {
        null
    }
    val splitCount = appInfo?.splitCount ?: 0
    val splitText = if (showCurrent && splitCount > 0) "$splitCount splits" else null
    val metaParts = listOfNotNull(versionText, apiText, splitText).joinToString(" · ")
    val findingCount = if (hasCurrent) results.size else if (isImporting) 0 else record?.findingCount ?: 0
    val patchableCount = if (hasCurrent) results.count { it.patchable } else if (isImporting) 0 else record?.patchableCount ?: 0
    val statsText = when {
        isImporting -> "Loading app info\u2026"
        isScanning -> "Scanning\u2026 $findingCount findings so far"
        hasCurrent && isHistoryView -> "$findingCount findings · $patchableCount patchable · history view"
        hasCurrent && !hasScanned -> "Info loaded · scan to find gates"
        hasCurrent -> "$findingCount findings · $patchableCount patchable"
        record != null -> "$findingCount findings · $patchableCount patchable"
        else -> "Import an APK above to see its info here."
    }
    val fileName = if (showCurrent) targetName else record?.fileName

    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(28.dp),
        border = BorderStroke(1.dp, scheme.outline.copy(alpha = 0.55f)),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "Loaded app info",
                    color = scheme.primary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.sp,
                    letterSpacing = 1.sp,
                    modifier = Modifier.weight(1f)
                )
                if (isImporting || isScanning) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(14.dp),
                        strokeWidth = 2.dp,
                        color = scheme.primary
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        if (isImporting) "LOADING" else "SCANNING",
                        color = scheme.primary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 10.sp,
                        letterSpacing = 0.8.sp
                    )
                }
            }
            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.Top
            ) {
                if (iconBitmap != null) {
                    Image(
                        bitmap = iconBitmap,
                        contentDescription = null,
                        modifier = Modifier
                            .size(56.dp)
                            .clip(RoundedCornerShape(16.dp)),
                        contentScale = ContentScale.Crop
                    )
                } else {
                    Box(
                        modifier = Modifier
                            .size(56.dp)
                            .clip(RoundedCornerShape(16.dp))
                            .background(scheme.primaryContainer),
                        contentAlignment = Alignment.Center
                    ) {
                        if (canOpen) {
                            Text(
                                title.take(1).uppercase(Locale.getDefault()),
                                color = scheme.primary,
                                fontWeight = FontWeight.Bold,
                                fontSize = 20.sp
                            )
                        } else {
                            ShieldIcon(color = scheme.primary, ok = true, modifier = Modifier.size(28.dp))
                        }
                    }
                }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        title,
                        color = scheme.onSurface,
                        fontWeight = FontWeight.Bold,
                        fontSize = 16.sp,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    if (!packageName.isNullOrBlank()) {
                        Spacer(Modifier.height(2.dp))
                        Text(
                            packageName,
                            color = scheme.onSurfaceVariant,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.5.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    if (metaParts.isNotBlank()) {
                        Spacer(Modifier.height(3.dp))
                        Text(
                            metaParts,
                            color = scheme.onSurfaceVariant,
                            fontSize = 11.5.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(Modifier.height(3.dp))
                    Text(
                        statsText,
                        color = if (canOpen) scheme.primary else scheme.onSurfaceVariant,
                        fontWeight = if (canOpen) FontWeight.SemiBold else FontWeight.Normal,
                        fontSize = 12.sp
                    )
                    if (hasCurrent && profile != null && profile.engine != AppProfile.Engine.ANDROID) {
                        Spacer(Modifier.height(3.dp))
                        Text(
                            "${profile.label} · ${profile.summary}",
                            color = scheme.onSurfaceVariant,
                            fontSize = 10.5.sp,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    if (hasCurrent && tamperRisks.isNotEmpty()) {
                        Spacer(Modifier.height(3.dp))
                        Text(
                            "Anti-tamper: ${tamperRisks.size} check(s)",
                            color = Orange,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 10.5.sp
                        )
                    }
                    if (!fileName.isNullOrBlank() && fileName != title) {
                        Spacer(Modifier.height(3.dp))
                        Text(
                            fileName,
                            color = scheme.onSurfaceVariant,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
            if (isScanning || isImporting) {
                Spacer(Modifier.height(10.dp))
                LinearProgressIndicator(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(4.dp)
                        .clip(RoundedCornerShape(2.dp)),
                    color = scheme.primary,
                    trackColor = scheme.surfaceVariant
                )
            }
            Spacer(Modifier.height(12.dp))
            Button(
                onClick = {
                    if (hasCurrent) onOpenCurrent() else record?.let(onOpenHistory)
                },
                enabled = canOpen,
                modifier = Modifier.fillMaxWidth().height(48.dp),
                shape = RoundedCornerShape(24.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = scheme.primary,
                    contentColor = scheme.onPrimary
                )
            ) {
                Text("Open", fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
            }
        }
    }
}

private fun formatSavedTime(ts: Long): String =
    SimpleDateFormat("MMM d, HH:mm", Locale.getDefault()).format(Date(ts))

@Composable
private fun CapabilitiesCard() {
    val scheme = MaterialTheme.colorScheme
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(28.dp),
        border = BorderStroke(1.dp, scheme.outline.copy(alpha = 0.55f)),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
            CapabilityRow("Gate tracing", "Premium, billing and root gates with evidence") {
                SearchIcon(color = it, modifier = Modifier.size(22.dp))
            }
            CapabilityDivider()
            CapabilityRow("Anti-tamper alerts", "Signature and integrity risk warnings") {
                ShieldIcon(color = it, ok = true, modifier = Modifier.size(22.dp))
            }
            CapabilityDivider()
            CapabilityRow("Step-by-step fixes", "Exact patch instructions for every finding") {
                ListIcon(color = it, modifier = Modifier.size(22.dp))
            }
            CapabilityDivider()
            CapabilityRow("Patch \u00b7 Rename \u00b7 Install", "Auto-patch dex/JS, rename, sign, verify, install") {
                WrenchIcon(color = it, modifier = Modifier.size(22.dp))
            }
        }
    }
}

@Composable
private fun CapabilityDivider() {
    Box(
        Modifier
            .fillMaxWidth()
            .padding(horizontal = 18.dp)
            .height(1.dp)
            .background(MaterialTheme.colorScheme.outline.copy(alpha = 0.45f))
    )
}

@Composable
private fun CapabilityRow(
    title: String,
    subtitle: String,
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
            Text(
                title,
                color = scheme.onSurface,
                fontWeight = FontWeight.Bold,
                fontSize = 14.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(2.dp))
            Text(
                subtitle,
                color = scheme.onSurfaceVariant,
                fontSize = 12.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun ScanActionCard(
    hasApp: Boolean,
    isImporting: Boolean,
    isScanning: Boolean,
    hasScanned: Boolean,
    isHistoryView: Boolean,
    results: List<AnalysisResult>,
    onPickApk: () -> Unit,
    onScan: () -> Unit,
    onCancelScan: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val statusText = when {
        isImporting -> "Loading app info from the picked file\u2026"
        !hasApp -> "No app loaded yet. Pick an APK or bundle to load its info, then scan it."
        isScanning -> "Scanning the app for possible premium, billing, root and anti-tamper gates\u2026"
        isHistoryView -> "Saved scan opened from history. Reload the APK below to scan it again."
        hasScanned -> "Scan complete \u00b7 ${results.size} finding(s) \u00b7 ${results.count { it.patchable }} patchable"
        else -> "App info is loaded. Tap Scan & analyze to look for possible findings."
    }
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(28.dp),
        border = BorderStroke(1.dp, scheme.primary.copy(alpha = 0.55f)),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Text(
                "SCAN & ANALYZE",
                color = scheme.primary,
                fontWeight = FontWeight.Bold,
                fontSize = 11.5.sp,
                letterSpacing = 1.1.sp
            )
            Spacer(Modifier.height(6.dp))
            Text(
                statusText,
                color = scheme.onSurfaceVariant,
                fontSize = 12.5.sp,
                lineHeight = 18.sp
            )
            if (!isHistoryView) {
                Spacer(Modifier.height(12.dp))
                when {
                    isImporting -> Button(
                        onClick = {},
                        enabled = false,
                        modifier = Modifier.fillMaxWidth().height(50.dp),
                        shape = RoundedCornerShape(25.dp),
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
                        Text("Loading app info\u2026", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                    }
                    !hasApp -> Button(
                        onClick = onPickApk,
                        modifier = Modifier.fillMaxWidth().height(50.dp),
                        shape = RoundedCornerShape(25.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = scheme.primary,
                            contentColor = scheme.onPrimary
                        )
                    ) {
                        Text("Choose APK or bundle", fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    }
                    isScanning -> Button(
                        onClick = onCancelScan,
                        modifier = Modifier.fillMaxWidth().height(48.dp),
                        shape = RoundedCornerShape(24.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = scheme.error,
                            contentColor = scheme.onError
                        )
                    ) {
                        Text("Stop scan", fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                    }
                    else -> Button(
                        onClick = onScan,
                        modifier = Modifier.fillMaxWidth().height(50.dp),
                        shape = RoundedCornerShape(25.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = scheme.primary,
                            contentColor = scheme.onPrimary
                        )
                    ) {
                        Text(
                            if (hasScanned) "Scan & analyze again" else "Scan & analyze",
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.sp
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ResultsContent(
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
    tamperRisks: List<TamperRisk>,
    autoSelectAll: Boolean,
    selected: Map<String, Boolean>,
    sortMode: SortMode = SortMode.CONFIDENCE,
    quickFilter: QuickFilter = QuickFilter.ALL,
    onCycleSort: () -> Unit = {},
    onCycleFilter: () -> Unit = {},
    scanKey: Long,
    findSignal: Int,
    isHistoryView: Boolean,
    canReloadHistory: Boolean,
    onReloadHistory: () -> Unit,
    onPickApk: () -> Unit,
    onScan: () -> Unit,
    onCancelScan: () -> Unit,
    onToggleSelect: (AnalysisResult) -> Unit,
    onOpenPatch: () -> Unit,
    onReset: () -> Unit,
    onDismissError: () -> Unit
) {
    var query by remember(scanKey) { mutableStateOf("") }
    var typeFilter by remember(scanKey) { mutableStateOf<AnalysisResult.Type?>(null) }
    val scrollState = rememberScrollState()
    var findingsOffset by remember(scanKey) { mutableStateOf(0) }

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
    val showFindings = hasScanned || isScanning || isHistoryView

    LaunchedEffect(findSignal) {
        if (findSignal > 0 && showFindings) {
            val target = if (findingsOffset > 0) {
                findingsOffset
            } else {
                snapshotFlow { findingsOffset }.first { it > 0 }
            }
            scrollState.animateScrollTo(target)
        }
    }

    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(scrollState)
            .padding(horizontal = 16.dp)
    ) {
        ScanActionCard(
            hasApp = hasApp,
            isImporting = isImporting,
            isScanning = isScanning,
            hasScanned = hasScanned,
            isHistoryView = isHistoryView,
            results = results,
            onPickApk = onPickApk,
            onScan = onScan,
            onCancelScan = onCancelScan
        )
        Spacer(Modifier.height(12.dp))
        if (isImporting) {
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f)),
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
                            "Loading app info\u2026",
                            color = MaterialTheme.colorScheme.onSurface,
                            fontWeight = FontWeight.Bold,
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
        } else if (hasApp) {
            AppInfoCard(appInfo, targetName, results, isScanning, hasScanned)
        }
        if (errorMessage != null) {
            Spacer(Modifier.height(10.dp))
            ErrorCard(errorMessage, onDismissError)
        }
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

        if (showFindings) {
            if (hasScanned || isHistoryView) {
                Spacer(Modifier.height(12.dp))
                Row(Modifier.fillMaxWidth()) {
                    Button(
                        onClick = onOpenPatch,
                        enabled = canPatch && !isScanning && selectedCount > 0 &&
                            (profile?.dexPatchable ?: true),
                        modifier = Modifier.weight(1f).height(50.dp),
                        shape = RoundedCornerShape(24.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary, contentColor = MaterialTheme.colorScheme.onPrimary)
                    ) {
                        Text(
                            when {
                                isHistoryView -> "History view"
                                selectedCount > 0 -> "Review & patch ($selectedCount)"
                                else -> "Select findings to patch"
                            },
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.5.sp
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    OutlinedButton(
                        onClick = onReset,
                        modifier = Modifier.height(50.dp),
                        shape = RoundedCornerShape(24.dp)
                    ) {
                        Text("New", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp)
                    }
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
                    placeholder = { Text("Search class, method, evidence…", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp) },
                    singleLine = true,
                    shape = RoundedCornerShape(20.dp),
                    textStyle = TextStyle(color = MaterialTheme.colorScheme.onSurface, fontSize = 12.5.sp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = MaterialTheme.colorScheme.primary,
                        unfocusedBorderColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.65f),
                        cursorColor = MaterialTheme.colorScheme.primary,
                        focusedContainerColor = Color.Transparent,
                        unfocusedContainerColor = Color.Transparent
                    )
                )
                Spacer(Modifier.width(8.dp))
                CircleIconButton(onClick = onCycleSort) {
                    SortIcon(color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(20.dp))
                }
                Spacer(Modifier.width(8.dp))
                FilterChipBox(
                    label = "Show " + quickFilter.label().lowercase(),
                    color = MaterialTheme.colorScheme.primary,
                    active = quickFilter != QuickFilter.ALL,
                    onClick = onCycleFilter
                )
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
                modifier = Modifier
                    .fillMaxWidth()
                    .onGloballyPositioned { coords ->
                        findingsOffset = coords.positionInParent().y.toInt()
                    },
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
                            "Tracing call graph \u00b7 ${results.size} found \u00b7 sorted by ${sortMode.label()}"
                        } else {
                            "${filtered.size} of ${results.size} \u00b7 showing ${quickFilter.label().lowercase()} \u00b7 sorted by ${sortMode.label()}"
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

            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                filtered.forEach { r ->
                    ResultCard(
                        r = r,
                        plan = plan[r.methodSignature],
                        selected = isSelected(r),
                        onToggleSelect = if (r.patchable && canPatch) {
                            { onToggleSelect(r) }
                        } else {
                            null
                        }
                    )
                }
                if (filtered.isEmpty()) {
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
                Spacer(Modifier.height(16.dp))
            }
        } else if (!isImporting && hasApp) {
            Spacer(Modifier.height(12.dp))
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f)),
                colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(Modifier.fillMaxWidth().padding(16.dp)) {
                    Text(
                        "Info loaded",
                        color = MaterialTheme.colorScheme.onSurface,
                        fontWeight = FontWeight.Bold,
                        fontSize = 15.sp
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "No findings yet. Tap Scan & analyze at the top to scan this app for possible premium, billing, root and anti-tamper gates.",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 12.5.sp,
                        lineHeight = 18.sp
                    )
                }
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}

@Composable
private fun PatchContent(
    results: List<AnalysisResult>,
    plan: Map<String, ApkPatcher.PlannedPatch>,
    selected: Map<String, Boolean>,
    autoSelectAll: Boolean,
    profile: AppProfile?,
    appInfo: AppInfo?,
    targetName: String?,
    isImporting: Boolean,
    isScanning: Boolean,
    hasScanned: Boolean,
    renameLabel: String,
    isPatching: Boolean,
    patchStatus: String?,
    patchedApkPath: String?,
    patchReport: ApkPatcher.PatchReport?,
    errorMessage: String?,
    isHistoryView: Boolean,
    onRenameLabelChange: (String) -> Unit,
    onToggleSelect: (AnalysisResult) -> Unit,
    onSelectAll: (Boolean) -> Unit,
    onRequestPatch: (List<AnalysisResult>) -> Unit,
    onInstall: () -> Unit,
    onCancelScan: () -> Unit,
    onReset: () -> Unit,
    onDismissError: () -> Unit,
    onOpenScan: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val patchable = results.filter { it.patchable }
    val manual = results.size - patchable.size
    fun isSelected(r: AnalysisResult): Boolean =
        r.patchable && (selected[r.methodSignature] ?: autoSelectAll)
    val chosen = patchable.filter { isSelected(it) }
    val dexReady = profile?.dexPatchable ?: true
    val currentLabel = appInfo?.label?.takeIf { it.isNotBlank() } ?: targetName
    val trimmedRename = renameLabel.trim()
    val renameActive = trimmedRename.isNotEmpty() && trimmedRename != currentLabel
    val canEdit = !isHistoryView && appInfo != null && !isImporting && !isScanning && !isPatching
    val canPatchNow = canEdit && (
        (chosen.isNotEmpty() && dexReady) ||
            (chosen.isEmpty() && renameActive)
        )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp)
    ) {
        Spacer(Modifier.height(8.dp))
        SectionLabel("Applied patches")
        Spacer(Modifier.height(8.dp))
        if (isPatching) {
            PatchProgress(patchStatus ?: "Patching…")
            if (patchReport != null) {
                Spacer(Modifier.height(8.dp))
                PatchReportCard(patchReport)
            }
        } else if (patchReport != null) {
            PatchReportCard(patchReport)
        } else {
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                border = BorderStroke(1.dp, scheme.outline.copy(alpha = 0.55f)),
                colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
            ) {
                Column(Modifier.fillMaxWidth().padding(14.dp)) {
                    Text(
                        "No patches applied yet",
                        color = scheme.onSurface,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        if (isHistoryView) {
                            "History view only shows the saved scan, not applied patches."
                        } else {
                            "Choose findings below and tap Patch app. Applied rewrites and the patched APK will appear here."
                        },
                        color = scheme.onSurfaceVariant,
                        fontSize = 12.sp,
                        lineHeight = 17.sp
                    )
                }
            }
        }
        if (patchedApkPath != null) {
            Spacer(Modifier.height(10.dp))
            PatchedCard(patchedApkPath, onInstall)
        }

        Spacer(Modifier.height(18.dp))
        SectionLabel("Rename app")
        Spacer(Modifier.height(6.dp))
        Text(
            "Optional · writes a new launcher display name into AndroidManifest.xml when you patch.",
            color = scheme.onSurfaceVariant,
            fontSize = 12.sp,
            lineHeight = 17.sp
        )
        Spacer(Modifier.height(8.dp))
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outline.copy(alpha = 0.55f)),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(14.dp)) {
                Text(
                    "New app name",
                    color = scheme.onSurface,
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.5.sp
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    "Current name: ${currentLabel ?: "unknown"}",
                    color = scheme.onSurfaceVariant,
                    fontSize = 11.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = renameLabel,
                    onValueChange = onRenameLabelChange,
                    enabled = canEdit,
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = {
                        Text(
                            currentLabel ?: "New app name",
                            color = scheme.onSurfaceVariant,
                            fontSize = 12.5.sp
                        )
                    },
                    singleLine = true,
                    shape = RoundedCornerShape(16.dp),
                    textStyle = TextStyle(color = scheme.onSurface, fontSize = 13.sp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = scheme.primary,
                        unfocusedBorderColor = scheme.outline.copy(alpha = 0.65f),
                        disabledBorderColor = scheme.outline.copy(alpha = 0.35f),
                        cursorColor = scheme.primary,
                        focusedContainerColor = Color.Transparent,
                        unfocusedContainerColor = Color.Transparent,
                        disabledContainerColor = Color.Transparent
                    )
                )
                if (isHistoryView) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "History view · reload the APK to rename it.",
                        color = Orange,
                        fontSize = 11.sp
                    )
                } else if (appInfo == null && !isImporting) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Import an APK first to rename it.",
                        color = scheme.onSurfaceVariant,
                        fontSize = 11.sp
                    )
                }
                if (trimmedRename.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        if (renameActive) {
                            "Will rename to \"$trimmedRename\" when you tap the patch button."
                        } else {
                            "Same as the current name."
                        },
                        color = if (renameActive) scheme.primary else scheme.onSurfaceVariant,
                        fontWeight = if (renameActive) FontWeight.SemiBold else FontWeight.Normal,
                        fontSize = 11.sp
                    )
                }
            }
        }

        Spacer(Modifier.height(18.dp))
        SectionLabel("Patch app")
        Spacer(Modifier.height(6.dp))
        Text(
            "Pick the patchable findings to rewrite. The APK is re-signed with the test key, so uninstall the original app before installing the patched build.",
            color = scheme.onSurfaceVariant,
            fontSize = 12.5.sp,
            lineHeight = 18.sp
        )
        Spacer(Modifier.height(12.dp))

        if (isImporting) {
            PatchProgress("Loading app info…")
        } else if (isScanning) {
            PatchProgress(patchStatus ?: "Scanning APK…")
        } else if (!hasScanned && !isHistoryView) {
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                border = BorderStroke(1.dp, scheme.outline.copy(alpha = 0.55f)),
                colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
            ) {
                Column(Modifier.fillMaxWidth().padding(14.dp)) {
                    Text(
                        "App not scanned yet",
                        color = scheme.onSurface,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "Run Scan & analyze first. Findings will appear here so you can choose what to patch.",
                        color = scheme.onSurfaceVariant,
                        fontSize = 12.sp,
                        lineHeight = 17.sp
                    )
                    Spacer(Modifier.height(10.dp))
                    Button(
                        onClick = onOpenScan,
                        modifier = Modifier.fillMaxWidth().height(44.dp),
                        shape = RoundedCornerShape(22.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = scheme.primary,
                            contentColor = scheme.onPrimary
                        )
                    ) {
                        Text("Go to Scan", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                    }
                }
            }
        } else if (patchable.isEmpty()) {
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                border = BorderStroke(1.dp, scheme.outline.copy(alpha = 0.55f)),
                colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
            ) {
                Column(Modifier.fillMaxWidth().padding(14.dp)) {
                    Text(
                        "Nothing to auto-patch",
                        color = scheme.onSurface,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        when {
                            isHistoryView -> "History view is read-only. Reload the APK from Scan to patch or rename it."
                            results.isEmpty() -> "No premium gate findings were detected in this scan. You can still rename the app above and tap the button below."
                            else -> "This scan has $manual finding(s), but none can be rewritten automatically. Follow the manual steps in the Scan tab."
                        },
                        color = scheme.onSurfaceVariant,
                        fontSize = 12.sp,
                        lineHeight = 17.sp
                    )
                }
            }
        } else {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    "${patchable.size} patchable finding(s)",
                    color = scheme.onSurface,
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.sp,
                    modifier = Modifier.weight(1f)
                )
                TextButton(onClick = { onSelectAll(true) }, enabled = canEdit) {
                    Text("Select all", color = scheme.primary, fontWeight = FontWeight.Bold, fontSize = 11.5.sp)
                }
                TextButton(onClick = { onSelectAll(false) }, enabled = canEdit) {
                    Text("Clear", color = scheme.onSurfaceVariant, fontWeight = FontWeight.Bold, fontSize = 11.5.sp)
                }
            }
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                patchable.forEach { r ->
                    val planned = plan[r.methodSignature]
                    val checked = isSelected(r)
                    val color = typeColor(r.type)
                    OutlinedCard(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(enabled = canEdit) { onToggleSelect(r) },
                        shape = RoundedCornerShape(20.dp),
                        border = BorderStroke(
                            1.dp,
                            if (checked) color.copy(alpha = 0.55f) else scheme.outline.copy(alpha = 0.40f)
                        ),
                        colors = CardDefaults.outlinedCardColors(
                            containerColor = if (checked) color.copy(alpha = 0.08f) else scheme.surface
                        )
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = if (canEdit) {
                                    { _: Boolean -> onToggleSelect(r) }
                                } else {
                                    null
                                },
                                enabled = canEdit,
                                colors = CheckboxDefaults.colors(
                                    checkedColor = color,
                                    checkmarkColor = Color(0xFF06131A),
                                    uncheckedColor = scheme.outline
                                )
                            )
                            Spacer(Modifier.width(4.dp))
                            Column(Modifier.weight(1f)) {
                                Text(
                                    r.description,
                                    color = scheme.onSurface,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 12.5.sp,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Spacer(Modifier.height(2.dp))
                                val planLine = when {
                                    planned == null -> r.location
                                    planned.applicable -> "Will rewrite: ${planned.detail}"
                                    else -> "Needs manual edit: ${planned.detail}"
                                }
                                Text(
                                    planLine,
                                    color = if (planned != null && !planned.applicable) Orange else scheme.onSurfaceVariant,
                                    fontSize = 10.5.sp,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }
            }
            if (manual > 0) {
                Spacer(Modifier.height(8.dp))
                Text(
                    "$manual finding(s) need manual steps — see the Scan tab.",
                    color = scheme.onSurfaceVariant,
                    fontSize = 11.5.sp
                )
            }
        }

        if (isHistoryView) {
            Spacer(Modifier.height(10.dp))
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                border = BorderStroke(1.dp, scheme.outline.copy(alpha = 0.55f)),
                colors = CardDefaults.outlinedCardColors(containerColor = Orange.copy(alpha = 0.10f))
            ) {
                Text(
                    "HISTORY VIEW · The APK is not loaded. Reload or rescan it from Scan before patching.",
                    color = Orange,
                    fontSize = 11.5.sp,
                    modifier = Modifier.fillMaxWidth().padding(12.dp)
                )
            }
        }
        if (profile != null && !profile.dexPatchable) {
            Spacer(Modifier.height(10.dp))
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                border = BorderStroke(1.dp, scheme.outline.copy(alpha = 0.55f)),
                colors = CardDefaults.outlinedCardColors(containerColor = Orange.copy(alpha = 0.08f))
            ) {
                Text(
                    "${profile.label}: dex auto-patching is not available for ${profile.engine.name.lowercase().replace('_', ' ')} apps.",
                    color = Orange,
                    fontSize = 11.5.sp,
                    modifier = Modifier.fillMaxWidth().padding(12.dp)
                )
            }
        }

        Spacer(Modifier.height(14.dp))
        Button(
            onClick = { onRequestPatch(chosen) },
            enabled = canPatchNow,
            modifier = Modifier.fillMaxWidth().height(52.dp),
            shape = RoundedCornerShape(26.dp),
            colors = ButtonDefaults.buttonColors(containerColor = scheme.primary, contentColor = scheme.onPrimary)
        ) {
            Text(
                when {
                    isPatching -> "Patching…"
                    isHistoryView -> "History view"
                    chosen.isNotEmpty() && renameActive -> "Patch app (${chosen.size}) + rename"
                    chosen.isNotEmpty() -> "Patch app (${chosen.size})"
                    renameActive -> "Rename app"
                    else -> "Patch app"
                },
                fontWeight = FontWeight.Bold,
                fontSize = 13.5.sp
            )
        }
        Spacer(Modifier.height(4.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            TextButton(onClick = onOpenScan) {
                Text("← Back to Scan", color = scheme.onSurfaceVariant, fontWeight = FontWeight.Bold, fontSize = 12.sp)
            }
            TextButton(
                onClick = if (isScanning) onCancelScan else onReset,
                enabled = !isPatching
            ) {
                Text(
                    if (isScanning) "Stop scan" else "New scan",
                    color = scheme.primary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.sp
                )
            }
        }
        if (errorMessage != null) {
            Spacer(Modifier.height(10.dp))
            ErrorCard(errorMessage, onDismissError)
        }
        Spacer(Modifier.height(24.dp))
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
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f)),
        colors = CardDefaults.outlinedCardColors(containerColor = Orange.copy(alpha = 0.10f))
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
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f)),
        colors = CardDefaults.outlinedCardColors(containerColor = accent.copy(alpha = 0.10f))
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

    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f)),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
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
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f)),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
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
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f)),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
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
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f)),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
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
