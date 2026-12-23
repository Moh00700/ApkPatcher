package com.apkpatcher.ui

import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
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
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.apkpatcher.InstalledAppItem
import com.apkpatcher.R
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.AppInfo
import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.analyzer.EngineWorkflow
import com.apkpatcher.analyzer.FridaHookGenerator
import com.apkpatcher.analyzer.PairIpNativePatcher
import com.apkpatcher.analyzer.TamperRisk
import com.apkpatcher.data.local.ScanRecord
import com.apkpatcher.patcher.ApkPatcher
import com.apkpatcher.patcher.ManifestRenamer
import java.util.Locale

/** True when this finding has an auto-patcher that can run for the detected engine. */
private fun isAutoPatchable(r: AnalysisResult, profile: AppProfile?): Boolean =
    r.patchable && !r.thirdParty && (
        r.patchEngine != null ||
            r.type == AnalysisResult.Type.PAIRIP_GUARD ||
            r.type == AnalysisResult.Type.PAIRIP_NATIVE ||
            (profile?.dexPatchable ?: true)
    )

/**
 * Installer-source findings are opt-in through the "Spoof install source" card:
 * the toggle force-includes every detected install-source check, and an explicit
 * checkbox selection still works when the toggle is off.
 */
private fun isFindingSelected(
    r: AnalysisResult,
    profile: AppProfile?,
    selected: Map<String, Boolean>,
    autoSelectAll: Boolean,
    spoofInstallSource: Boolean
): Boolean {
    if (!isAutoPatchable(r, profile)) return false
    if (r.type == AnalysisResult.Type.INSTALL_SOURCE) {
        return spoofInstallSource || selected[r.methodSignature] == true
    }
    if (r.risky) return selected[r.methodSignature] == true
    return selected[r.methodSignature] ?: autoSelectAll
}

/** Enum saver for rememberSaveable: persists the constant name across rotation/process recreation. */
private fun <E : Enum<E>> enumStateSaver(values: Iterable<E>): Saver<E, String> =
    Saver(save = { it.name }, restore = { name -> values.firstOrNull { it.name == name } })

@Composable
fun ScannerScreen(
    targetName: String?,
    isImporting: Boolean = false,
    isScanning: Boolean,
    hasScanned: Boolean = false,
    renameLabel: String = "",
    packageId: String = "",
    includeThirdParty: Boolean = false,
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
    spoofInstallSource: Boolean = false,
    installerTarget: String = "com.android.vending",
    cacheSizeBytes: Long = 0,
    installedApps: List<InstalledAppItem> = emptyList(),
    isLoadingInstalledApps: Boolean = false,
    saveHistory: Boolean = true,
    confettiEnabled: Boolean = true,
    appVersion: String = "",
    scanKey: Long = 0,
    selectedFindings: MutableMap<String, Boolean>,
    isHistoryView: Boolean = false,
    canReloadHistory: Boolean = false,
    themeMode: ThemeMode = ThemeMode.CYBER,
    themeStyle: ThemeStyle = ThemeStyle.DARK,
    onThemeModeChange: (ThemeMode) -> Unit = {},
    onThemeStyleChange: (ThemeStyle) -> Unit = {},
    onPickApk: () -> Unit,
    onScan: () -> Unit = {},
    onCancelScan: () -> Unit,
    onRenameLabelChange: (String) -> Unit = {},
    onPackageIdChange: (String) -> Unit = {},
    onAutoPatch: (List<AnalysisResult>, String?, String?, String) -> Unit,
    onInstall: () -> Unit,
    onShareReport: () -> Unit = {},
    onExportReport: () -> Unit = {},
    onShareApk: () -> Unit = {},
    onExportApk: () -> Unit = {},
    onReset: () -> Unit,
    onDismissError: () -> Unit,
    onOpenHistoryRecord: (ScanRecord) -> Unit = {},
    onRescanHistoryRecord: (ScanRecord) -> Unit = {},
    onReloadHistory: () -> Unit = {},
    onDeleteHistory: (Long) -> Unit = {},
    onClearHistory: () -> Unit = {},
    onAutoSelectAllChange: (Boolean) -> Unit = {},
    onSpoofInstallSourceChange: (Boolean) -> Unit = {},
    onInstallerTargetChange: (String) -> Unit = {},
    onSaveHistoryChange: (Boolean) -> Unit = {},
    onConfettiChange: (Boolean) -> Unit = {},
    onIncludeThirdPartyChange: (Boolean) -> Unit = {},
    onOpenInstallSettings: () -> Unit = {},
    onClearCache: () -> Unit = {},
    onRefreshCacheSize: () -> Unit = {},
    onLoadInstalledApps: () -> Unit = {},
    onPickInstalledApp: (String) -> Unit = {},
    keystoreFileName: String? = null,
    keystoreActive: Boolean = false,
    onPickKeystoreFile: () -> Unit = {},
    onUnlockKeystore: (String) -> Unit = {},
    onClearKeystore: () -> Unit = {}
) {
    var showSettings by rememberSaveable { mutableStateOf(false) }
    var sortMode by rememberSaveable(stateSaver = enumStateSaver(SortMode.entries)) {
        mutableStateOf(SortMode.CONFIDENCE)
    }
    var quickFilter by rememberSaveable(stateSaver = enumStateSaver(QuickFilter.entries)) {
        mutableStateOf(QuickFilter.ALL)
    }

    var currentTab by rememberSaveable(stateSaver = enumStateSaver(BottomTab.entries)) {
        mutableStateOf(BottomTab.START)
    }
    var findSignal by rememberSaveable { mutableStateOf(0) }
    var pendingPatch by remember(scanKey) { mutableStateOf<List<AnalysisResult>?>(null) }
    var pendingRename by remember(scanKey) { mutableStateOf<String?>(null) }
    var pendingPackage by remember(scanKey) { mutableStateOf<String?>(null) }
    var pendingInstallerTarget by remember(scanKey) { mutableStateOf<String?>(null) }
    // Selection lives in the ViewModel (survives rotation); the ViewModel
    // clears it whenever scanKey advances for a new scan/session.
    val selected: MutableMap<String, Boolean> = selectedFindings

    fun isChosen(r: AnalysisResult): Boolean =
        isFindingSelected(r, profile, selected, autoSelectAll, spoofInstallSource)

    val requestPatch: (List<AnalysisResult>) -> Unit = { chosen ->
        val currentLabel = appInfo?.label?.takeIf { it.isNotBlank() } ?: targetName
        val newName = renameLabel.trim().takeIf { it.isNotEmpty() && it != currentLabel }
        val newPkg = packageId.trim().takeIf { it.isNotEmpty() && it != appInfo?.packageName }
        if (chosen.isNotEmpty() || newName != null || newPkg != null) {
            if (tamperRisks.any { it.severity == TamperRisk.Severity.HIGH }) {
                pendingPatch = chosen
                pendingRename = newName
                pendingPackage = newPkg
                pendingInstallerTarget = installerTarget
            } else {
                onAutoPatch(chosen, newName, newPkg, installerTarget)
            }
        }
    }

    // Custom RVA patch: wraps the finding in a synthetic elf-rva asset
    // finding and runs it through the normal request-patch flow (tamper
    // confirmation, repack and signing included).
    val applyCustomRva: (AnalysisResult, String, String) -> Unit = { finding, rvaText, bytesText ->
        requestPatch(
            listOf(
                finding.copy(
                    patchEngine = PairIpNativePatcher.PATCH_ENGINE_RVA,
                    assetToken = "${rvaText.trim()}:${bytesText.trim()}",
                    patchable = true
                )
            )
        )
    }

    // Select or clear a whole defense layer with one tap. The install-source
    // group is driven by the master "Spoof install source" switch, so tapping
    // that chip flips the switch instead of individual cards. Risky model
    // getters are never auto-selected, matching the "Select all" behaviour.
    val toggleGroup: (List<AnalysisResult>) -> Unit = { group ->
        when {
            group.isEmpty() -> {}
            group.all { it.type == AnalysisResult.Type.INSTALL_SOURCE } ->
                onSpoofInstallSourceChange(!spoofInstallSource)
            else -> {
                // Risky findings stay out of the "all on" calculation (see
                // groupToggleTarget): counting them made mixed groups toggle
                // on forever and never off. Turning a group on skips risky
                // findings; turning it off clears everything, risky included.
                val target = groupToggleTarget(group) { isChosen(it) }
                val onlyRisky = group.all { it.risky }
                group.forEach { r ->
                    if (!target || !r.risky || onlyRisky) selected[r.methodSignature] = target
                }
            }
        }
    }

    val hasLoaded = targetName != null || results.isNotEmpty() || isScanning || isImporting ||
        isHistoryView || appInfo != null || profile != null || tamperRisks.isNotEmpty() ||
        patchReport != null || patchedApkPath != null
    val noScan = !hasLoaded

    LaunchedEffect(showSettings) {
        if (showSettings) onRefreshCacheSize()
    }
    LaunchedEffect(isScanning) {
        if (isScanning) {
            currentTab = BottomTab.SCAN
            showSettings = false
        }
    }
    LaunchedEffect(isHistoryView) {
        if (isHistoryView) {
            currentTab = BottomTab.SCAN
            showSettings = false
        }
    }

    val resetToStart: () -> Unit = {
        showSettings = false
        currentTab = BottomTab.START
        onReset()
    }

    BackHandler(
        enabled = showSettings || currentTab != BottomTab.START
    ) {
        if (showSettings) {
            showSettings = false
        } else if (currentTab != BottomTab.START) {
            currentTab = BottomTab.START
        }
    }

    val selectedTab = if (showSettings) BottomTab.SETTINGS else currentTab

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        bottomBar = {
            BottomNav(
                selected = selectedTab,
                onStart = {
                    showSettings = false
                    currentTab = BottomTab.START
                },
                onScanTab = {
                    showSettings = false
                    currentTab = BottomTab.SCAN
                    findSignal++
                },
                onPatch = {
                    showSettings = false
                    currentTab = BottomTab.PATCH
                },
                onHistory = {
                    showSettings = false
                    currentTab = BottomTab.HISTORY
                },
                onSettings = {
                    showSettings = true
                },
                patchCount = results.count { isChosen(it) }
            )
        }
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            ConfettiBackground(Modifier.fillMaxSize(), enabled = confettiEnabled)
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .background(Color.Transparent)
            ) {
                if (currentTab == BottomTab.START && !showSettings) {
                    BrandingHeader()
                } else {
                    CompactHeader(
                        when {
                            showSettings -> "Settings"
                            currentTab == BottomTab.SCAN -> "Scan"
                            currentTab == BottomTab.PATCH -> "Patch"
                            currentTab == BottomTab.HISTORY -> "History"
                            else -> "Start"
                        }
                    )
                }
                when {
                    showSettings -> SettingsContent(
                        autoSelectAll = autoSelectAll,
                        saveHistory = saveHistory,
                        confettiEnabled = confettiEnabled,
                        includeThirdParty = includeThirdParty,
                        appVersion = appVersion,
                        themeMode = themeMode,
                        themeStyle = themeStyle,
                        onThemeModeChange = onThemeModeChange,
                        onThemeStyleChange = onThemeStyleChange,
                        onAutoSelectAllChange = onAutoSelectAllChange,
                        onSaveHistoryChange = onSaveHistoryChange,
                        onConfettiChange = onConfettiChange,
                        onIncludeThirdPartyChange = onIncludeThirdPartyChange,
                        onOpenInstallSettings = onOpenInstallSettings,
                        cacheSizeLabel = if (cacheSizeBytes <= 0) "0 B" else workflowSizeLabel(cacheSizeBytes),
                        onClearCache = onClearCache,
                        keystoreFileName = keystoreFileName,
                        keystoreActive = keystoreActive,
                        onPickKeystoreFile = onPickKeystoreFile,
                        onUnlockKeystore = onUnlockKeystore,
                        onClearKeystore = onClearKeystore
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
                        onPickApk = onPickApk,
                        onDismissError = onDismissError,
                        onOpenCurrent = { currentTab = BottomTab.SCAN },
                        installedApps = installedApps,
                        isLoadingInstalledApps = isLoadingInstalledApps,
                        onLoadInstalledApps = onLoadInstalledApps,
                        onPickInstalledApp = onPickInstalledApp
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
                            spoofInstallSource = spoofInstallSource,
                            profile = profile,
                            appInfo = appInfo,
                            targetName = targetName,
                            isImporting = isImporting,
                            isScanning = isScanning,
                            hasScanned = hasScanned,
                            renameLabel = renameLabel,
                            packageId = packageId,
                            isPatching = isPatching,
                            patchStatus = patchStatus,
                            patchedApkPath = patchedApkPath,
                            patchReport = patchReport,
                            errorMessage = errorMessage,
                            isHistoryView = isHistoryView,
                            onRenameLabelChange = onRenameLabelChange,
                            onPackageIdChange = onPackageIdChange,
                            onSpoofInstallSourceChange = onSpoofInstallSourceChange,
                            installerTarget = installerTarget,
                            onInstallerTargetChange = onInstallerTargetChange,
                            onToggleSelect = { r -> selected[r.methodSignature] = !isChosen(r) },
                            onSelectAll = { include ->
                                // Clear must also turn the install-source
                                // master switch off: those findings count as
                                // chosen while it is on, regardless of the map.
                                if (!include) onSpoofInstallSourceChange(false)
                                results.forEach { r ->
                                    if (isAutoPatchable(r, profile) && (!include || !r.risky)) {
                                        selected[r.methodSignature] = include
                                    }
                                }
                            },
                            onToggleGroup = toggleGroup,
                            onRequestPatch = requestPatch,
                            onInstall = onInstall,
                            onShareReport = onShareReport,
                            onExportReport = onExportReport,
                            onShareApk = onShareApk,
                            onExportApk = onExportApk,
                            onCancelScan = onCancelScan,
                            onReset = resetToStart,
                            onDismissError = onDismissError,
                            onOpenScan = {
                                currentTab = BottomTab.SCAN
                                findSignal++
                            }
                        )
                    }
                    currentTab == BottomTab.HISTORY -> HistoryContent(
                        records = history,
                        onOpen = { rec ->
                            onOpenHistoryRecord(rec)
                            currentTab = BottomTab.SCAN
                        },
                        onRescan = { rec ->
                            onRescanHistoryRecord(rec)
                            currentTab = BottomTab.SCAN
                        },
                        onDelete = onDeleteHistory,
                        onClear = onClearHistory
                    )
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
                        spoofInstallSource = spoofInstallSource,
                        selected = selected,
                        sortMode = sortMode,
                        quickFilter = quickFilter,
                        onCycleSort = { sortMode = sortMode.next() },
                        onQuickFilterChange = { quickFilter = it },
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
                        onCustomRvaPatch = applyCustomRva,
                        onReset = resetToStart,
                        onDismissError = onDismissError
                    )
                }
            }
        }
    }

    pendingPatch?.let { chosen ->
        TamperWarningDialog(
            risks = tamperRisks,
            onConfirm = {
                pendingPatch = null
                onAutoPatch(chosen, pendingRename, pendingPackage, pendingInstallerTarget ?: installerTarget)
                pendingRename = null
                pendingPackage = null
                pendingInstallerTarget = null
            },
            onDismiss = {
                pendingPatch = null
                pendingRename = null
                pendingPackage = null
                pendingInstallerTarget = null
            }
        )
    }
}

private enum class SortMode { CONFIDENCE, NAME, TYPE }

private enum class QuickFilter { ALL, PATCHABLE, MANUAL, ROOT }

/** A named bundle of finding types the user can select/patch with a single tap. */
private data class PatchGroup(
    val label: String,
    val color: Color,
    val types: Set<AnalysisResult.Type>
)

@Composable
private fun currentPatchGroups(): List<PatchGroup> = listOf(
    PatchGroup(
        "PairIP",
        Purple(),
        setOf(AnalysisResult.Type.PAIRIP_GUARD, AnalysisResult.Type.PAIRIP_NATIVE)
    ),
    PatchGroup("License", Blue(), setOf(AnalysisResult.Type.LICENSE_GATE)),
    PatchGroup("Tamper / signature", Red(), setOf(AnalysisResult.Type.TAMPER_CHECK)),
    PatchGroup("Install source", Teal(), setOf(AnalysisResult.Type.INSTALL_SOURCE)),
    PatchGroup(
        "Trackers / ads",
        Indigo(),
        setOf(AnalysisResult.Type.TRACKER_CALL, AnalysisResult.Type.PROMOTED_CONTENT)
    ),
    PatchGroup(
        "Premium gates",
        Gold(),
        setOf(
            AnalysisResult.Type.ROOT_GATE,
            AnalysisResult.Type.BILLING_GATE,
            AnalysisResult.Type.PREMIUM_CHECK,
            AnalysisResult.Type.PREF_GATE,
            AnalysisResult.Type.FLAG_TOGGLE,
            AnalysisResult.Type.BRANCH_GATE,
            AnalysisResult.Type.NETWORK_VERIFY,
            AnalysisResult.Type.COROUTINE_GATE,
            AnalysisResult.Type.ENCRYPTED_CONFIG,
            AnalysisResult.Type.OBSCURED_LOGIC
        )
    )
)

private fun SortMode.next(): SortMode = when (this) {
    SortMode.CONFIDENCE -> SortMode.NAME
    SortMode.NAME -> SortMode.TYPE
    SortMode.TYPE -> SortMode.CONFIDENCE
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
private fun BrandingHeader() {
    val scheme = MaterialTheme.colorScheme
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 14.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Row(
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
        Spacer(Modifier.height(6.dp))
        Text(
            "Patch premium gates in apps you own.",
            color = scheme.onSurfaceVariant,
            fontSize = 13.5.sp
        )
    }
}

/** Slim header for inner tabs, instead of the tall branding header. */
@Composable
private fun CompactHeader(title: String) {
    val scheme = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(32.dp)
                .clip(RoundedCornerShape(10.dp))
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
            Text("Apk", color = scheme.primary, fontWeight = FontWeight.Black, fontSize = 17.sp)
            Text("Patcher", color = scheme.onSurface, fontWeight = FontWeight.Black, fontSize = 17.sp)
        }
        Spacer(Modifier.weight(1f))
        Text(title, color = scheme.primary, fontWeight = FontWeight.Bold, fontSize = 13.sp)
    }
}

@Composable
fun SectionLabel(text: String) {
    Text(
        text,
        color = MaterialTheme.colorScheme.primary,
        fontWeight = FontWeight.Bold,
        fontSize = 13.sp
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
    onPickApk: () -> Unit,
    onDismissError: () -> Unit,
    onOpenCurrent: () -> Unit,
    installedApps: List<InstalledAppItem> = emptyList(),
    isLoadingInstalledApps: Boolean = false,
    onLoadInstalledApps: () -> Unit = {},
    onPickInstalledApp: (String) -> Unit = {}
) {
    var showInstalledPicker by rememberSaveable { mutableStateOf(false) }
    val hasCurrent = targetName != null || appInfo != null || results.isNotEmpty() ||
        isImporting || isScanning || isHistoryView
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 4.dp)
    ) {
        ImportCard(
            onPickApk = onPickApk,
            onPickInstalled = {
                showInstalledPicker = true
                onLoadInstalledApps()
            }
        )
        if (errorMessage != null) {
            Spacer(Modifier.height(10.dp))
            ErrorCard(errorMessage, onDismissError)
        }
        Spacer(Modifier.height(16.dp))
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
            onOpenCurrent = onOpenCurrent
        )
        Spacer(Modifier.height(22.dp))
        SectionLabel("What it does")
        Spacer(Modifier.height(10.dp))
        CapabilitiesCard()
        Spacer(Modifier.height(22.dp))
        SectionLabel("Engine capability matrix")
        Spacer(Modifier.height(6.dp))
        Text(
            "Auto-patching is limited to app-owned code. Engines marked manual-only get evidence and exact steps in the Scan tab; they are never rewritten automatically.",
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            fontSize = 12.sp,
            lineHeight = 17.sp
        )
        Spacer(Modifier.height(10.dp))
        CapabilityMatrixCard()
        Spacer(Modifier.height(24.dp))
    }
    if (showInstalledPicker) {
        InstalledAppPickerDialog(
            apps = installedApps,
            loading = isLoadingInstalledApps,
            onDismiss = { showInstalledPicker = false },
            onPick = { pkg ->
                showInstalledPicker = false
                onPickInstalledApp(pkg)
            }
        )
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
private fun ImportCard(onPickApk: () -> Unit, onPickInstalled: () -> Unit = {}) {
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
            Spacer(Modifier.height(10.dp))
            OutlinedButton(
                onClick = onPickInstalled,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp),
                shape = RoundedCornerShape(24.dp)
            ) {
                Text("Pick installed app", fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
            }
        }
    }
}

@Composable
private fun InstalledAppPickerDialog(
    apps: List<InstalledAppItem>,
    loading: Boolean,
    onDismiss: () -> Unit,
    onPick: (String) -> Unit
) {
    var query by remember { mutableStateOf("") }
    val visible = apps.filter { app ->
        val q = query.trim().lowercase()
        q.isEmpty() || app.label.lowercase().contains(q) || app.packageName.lowercase().contains(q)
    }
    val scheme = MaterialTheme.colorScheme
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Pick installed app") },
        text = {
            Column(Modifier.fillMaxWidth().heightIn(max = 520.dp)) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("Search label or package…", fontSize = 12.sp) },
                    singleLine = true,
                    shape = RoundedCornerShape(20.dp)
                )
                Spacer(Modifier.height(10.dp))
                if (loading) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = scheme.primary
                        )
                        Spacer(Modifier.width(10.dp))
                        Text(
                            "Loading installed apps…",
                            color = scheme.onSurfaceVariant,
                            fontSize = 12.5.sp
                        )
                    }
                } else if (visible.isEmpty()) {
                    Text(
                        if (apps.isEmpty()) {
                            "No launchable apps were found on this device."
                        } else {
                            "No installed apps match \"$query\"."
                        },
                        color = scheme.onSurfaceVariant,
                        fontSize = 12.5.sp,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )
                } else {
                    LazyColumn(
                        modifier = Modifier.fillMaxWidth().heightIn(max = 380.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        items(visible, key = { it.packageName }) { app ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(12.dp))
                                    .clickable { onPick(app.packageName) }
                                    .padding(10.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(40.dp)
                                        .clip(RoundedCornerShape(10.dp))
                                        .background(scheme.primaryContainer),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(
                                        app.label.take(1).uppercase(java.util.Locale.getDefault()),
                                        color = scheme.primary,
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 15.sp
                                    )
                                }
                                Spacer(Modifier.width(10.dp))
                                Column(Modifier.weight(1f)) {
                                    Text(
                                        app.label,
                                        color = scheme.onSurface,
                                        fontWeight = FontWeight.SemiBold,
                                        fontSize = 13.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        app.packageName,
                                        color = scheme.onSurfaceVariant,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 10.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    workflowSizeLabel(app.sizeBytes),
                                    color = scheme.onSurfaceVariant,
                                    fontSize = 10.sp
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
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
    onOpenCurrent: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val showCurrent = hasCurrent || isImporting
    val title = when {
        isImporting -> targetName?.takeIf { it.isNotBlank() } ?: "Loading APK info\u2026"
        hasCurrent -> appInfo?.label?.takeIf { it.isNotBlank() }
            ?: targetName
            ?: if (isScanning) "Scanning APK\u2026" else "Loaded APK"
        else -> "No app loaded yet"
    }
    val iconBitmap = remember(showCurrent, appInfo?.icon) {
        (if (showCurrent) appInfo?.icon else null)?.asImageBitmap()
    }
    val canOpen = !isImporting && hasCurrent
    val packageName = if (showCurrent) appInfo?.packageName else null
    val versionName = if (showCurrent) appInfo?.versionName else null
    val versionCode = if (showCurrent) appInfo?.versionCode else null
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
    val findingCount = if (hasCurrent) results.size else 0
    val patchableCount = if (hasCurrent) results.count { isAutoPatchable(it, profile) } else 0
    val statsText = when {
        isImporting -> "Loading app info\u2026"
        isScanning -> "Scanning\u2026 $findingCount findings so far"
        hasCurrent && isHistoryView -> "$findingCount findings · $patchableCount patchable · history view"
        hasCurrent && !hasScanned -> "Info loaded · scan to look for gates"
        hasCurrent -> "$findingCount findings · $patchableCount patchable"
        else -> "Import an APK above to see its info here."
    }
    val fileName = if (showCurrent) targetName else null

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
                            color = Orange(),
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
                onClick = onOpenCurrent,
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

private data class CapabilityRowData(
    val engine: String,
    val auto: String,
    val manual: String
)

private val CAPABILITY_MATRIX = listOf(
    CapabilityRowData(
        "Native Android (dex)",
        "Boolean gate methods, int flags and field writes in app-owned classes",
        "Native .so gates, encrypted assets, anti-tamper and third-party SDK classes"
    ),
    CapabilityRowData(
        "React Native",
        "Plain JS gate functions in assets/index.android.bundle",
        "Hermes bytecode (HASM review only), native modules and SDK code"
    ),
    CapabilityRowData(
        "Cordova / Ionic / Capacitor",
        "Plain JS gates in assets/www",
        "Native plugins, encrypted payloads and remote config"
    ),
    CapabilityRowData(
        "Unity",
        "Mono: simple boolean gates in plain app DLLs (Assembly-CSharp.dll)",
        "IL2CPP libil2cpp.so, encrypted global-metadata.dat, server entitlement bypass"
    ),
    CapabilityRowData(
        "Flutter",
        "—",
        "Dart AOT code in lib/…/libapp.so via blutter and ARM64/ARM32 edits"
    ),
    CapabilityRowData(
        "Xamarin / .NET",
        "Plain app DLL boolean gate methods",
        "Complex methods, obfuscation, native AOT and SDK assemblies"
    ),
    CapabilityRowData(
        "Godot",
        "—",
        "PCK assets, GDScript recovery and native modules"
    ),
    CapabilityRowData(
        "Unreal",
        "—",
        "Pak/uasset/Blueprint edits, libUE4.so/libUnreal.so and pak signing"
    ),
    CapabilityRowData(
        "Every engine",
        "Rename app label · change package ID · repack + sign + install",
        "Third-party analysis (opt-in); no fake purchases, server entitlement bypass or guaranteed tamper bypass"
    )
)

@Composable
private fun CapabilityMatrixCard() {
    val scheme = MaterialTheme.colorScheme
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(28.dp),
        border = BorderStroke(1.dp, scheme.outline.copy(alpha = 0.55f)),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    "ENGINE",
                    color = scheme.onSurfaceVariant,
                    fontWeight = FontWeight.Bold,
                    fontSize = 9.5.sp,
                    letterSpacing = 0.8.sp,
                    modifier = Modifier.width(110.dp)
                )
                Text(
                    "AUTO-PATCHABLE",
                    color = Green(),
                    fontWeight = FontWeight.Bold,
                    fontSize = 9.5.sp,
                    letterSpacing = 0.8.sp,
                    modifier = Modifier.weight(1f)
                )
                Text(
                    "MANUAL ONLY",
                    color = Orange(),
                    fontWeight = FontWeight.Bold,
                    fontSize = 9.5.sp,
                    letterSpacing = 0.8.sp,
                    modifier = Modifier.weight(1f)
                )
            }
            CapabilityDivider()
            CAPABILITY_MATRIX.forEachIndexed { index, row ->
                Column(
                    Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 10.dp)
                ) {
                    Text(
                        row.engine,
                        color = scheme.onSurface,
                        fontWeight = FontWeight.Bold,
                        fontSize = 12.5.sp
                    )
                    Spacer(Modifier.height(4.dp))
                    Row(Modifier.fillMaxWidth()) {
                        Text(
                            row.auto,
                            color = if (row.auto == "—") scheme.onSurfaceVariant else Green(),
                            fontSize = 10.5.sp,
                            lineHeight = 14.sp,
                            modifier = Modifier.weight(1f)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            row.manual,
                            color = Orange(),
                            fontSize = 10.5.sp,
                            lineHeight = 14.sp,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
                if (index != CAPABILITY_MATRIX.lastIndex) CapabilityDivider()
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
    profile: AppProfile?,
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
        hasScanned -> "Scan complete \u00b7 ${results.size} finding(s) \u00b7 ${results.count { isAutoPatchable(it, profile) }} patchable"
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
                "Scan & analyze",
                color = scheme.primary,
                fontWeight = FontWeight.Bold,
                fontSize = 12.sp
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
    spoofInstallSource: Boolean,
    selected: Map<String, Boolean>,
    sortMode: SortMode = SortMode.CONFIDENCE,
    quickFilter: QuickFilter = QuickFilter.ALL,
    onCycleSort: () -> Unit = {},
    onQuickFilterChange: (QuickFilter) -> Unit = {},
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
    onCustomRvaPatch: ((AnalysisResult, String, String) -> Unit)? = null,
    onReset: () -> Unit,
    onDismissError: () -> Unit
) {
    var query by remember(scanKey) { mutableStateOf("") }
    var typeFilter by remember(scanKey) { mutableStateOf<AnalysisResult.Type?>(null) }
    val scrollState = rememberLazyListState()

    fun isSelected(r: AnalysisResult): Boolean =
        isFindingSelected(r, profile, selected, autoSelectAll, spoofInstallSource)

    val canPatch = !isHistoryView
    val selectedFindings = if (canPatch) results.filter { isSelected(it) } else emptyList()
    val selectedCount = selectedFindings.size
    val selectedRunnable = selectedFindings.isNotEmpty() && selectedFindings.all { isAutoPatchable(it, profile) }
    val types = results.map { it.type }.distinct()
    fun matchesQuickFilter(f: QuickFilter, r: AnalysisResult): Boolean = when (f) {
        QuickFilter.ALL -> true
        QuickFilter.PATCHABLE -> isAutoPatchable(r, profile)
        QuickFilter.MANUAL -> !isAutoPatchable(r, profile)
        QuickFilter.ROOT -> r.type == AnalysisResult.Type.ROOT_GATE
    }
    val quickMatched = results.filter { matchesQuickFilter(quickFilter, it) }
    val quickCounts = QuickFilter.entries.associateWith { f ->
        results.count { matchesQuickFilter(f, it) }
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

    // Index of the search/filter/findings header item in the LazyColumn:
    // 0 = scan action card, then the conditional notice items above it.
    val findingsHeaderIndex = 1 +
        (if (isImporting || hasApp) 1 else 0) +
        (if (errorMessage != null) 1 else 0) +
        (if (isHistoryView) 1 else 0) +
        (if (tamperRisks.isNotEmpty()) 1 else 0) +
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
            onPickApk = onPickApk,
            onScan = onScan,
            onCancelScan = onCancelScan
        )
        }
        if (isImporting) {
            item {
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
                        modifier = Modifier.weight(1f).height(50.dp),
                        shape = RoundedCornerShape(24.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary, contentColor = MaterialTheme.colorScheme.onPrimary)
                    ) {
                        Text(
                            when {
                                isHistoryView -> "History view"
                                selectedCount > 0 && !selectedRunnable -> "$selectedCount selected · manual patch"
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
            }

            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                verticalAlignment = Alignment.CenterVertically
            ) {
                QuickFilter.entries.forEachIndexed { index, f ->
                    if (index > 0) Spacer(Modifier.width(6.dp))
                    FilterChipBox(
                        label = "${f.label()} ${quickCounts[f] ?: 0}",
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
            } // header item
            items(filtered, key = { it.methodSignature }) { r ->
                    ResultCard(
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
        } else if (!isImporting && hasApp) {
            item {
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
            }
            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}

@Composable
private fun InstallSourceCard(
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
    val accent = if (checked) scheme.primary else scheme.onSurfaceVariant
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(
            1.dp,
            if (checked) scheme.primary.copy(alpha = 0.70f) else scheme.outline.copy(alpha = 0.55f)
        ),
        colors = CardDefaults.outlinedCardColors(
            containerColor = if (checked) scheme.primary.copy(alpha = 0.08f) else scheme.surface
        )
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(
                        "Spoof install source",
                        color = scheme.onSurface,
                        fontWeight = FontWeight.Bold,
                        fontSize = 15.5.sp
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Makes the app think it was installed from a specific store (default: Google Play).",
                        color = scheme.onSurfaceVariant,
                        fontSize = 12.sp,
                        lineHeight = 17.sp
                    )
                }
                Spacer(Modifier.width(8.dp))
                CircleIconButton(onClick = { showDetails = !showDetails }) {
                    GearIcon(color = accent, modifier = Modifier.size(20.dp))
                }
                Spacer(Modifier.width(8.dp))
                CircleIconButton(onClick = { expanded = !expanded }) {
                    Text(if (expanded) "▾" else "▸", color = accent, fontSize = 14.sp)
                }
            }
            if (expanded) {
            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .clickable(enabled = canEdit) { onChange(!checked) },
                verticalAlignment = Alignment.CenterVertically
            ) {
                Switch(
                    checked = checked,
                    onCheckedChange = { onChange(it) },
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
                            "On · detected installer checks will return \"$targetPackage\""
                        } else {
                            "Off · leave the installer source untouched"
                        },
                        color = if (checked) scheme.primary else scheme.onSurface,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 12.5.sp,
                        lineHeight = 16.sp
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        if (detected > 0) {
                            "$detected app-owned installer-source check(s) detected in this scan"
                        } else {
                            "No app-owned installer-source check detected in this scan"
                        },
                        color = if (detected > 0) scheme.onSurfaceVariant else Orange(),
                        fontSize = 11.sp,
                        lineHeight = 15.sp
                    )
                }
            }
            Spacer(Modifier.height(10.dp))
            Text(
                "Useful when an app blocks features or shows errors because it detects it was not installed from the Play Store.",
                color = scheme.onSurfaceVariant,
                fontSize = 12.sp,
                lineHeight = 17.sp
            )
            Spacer(Modifier.height(8.dp))
            Text(
                "Only affects what the app itself sees. It does not change the real system install record.",
                color = scheme.onSurfaceVariant,
                fontSize = 12.sp,
                lineHeight = 17.sp
            )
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
                    "Target store package",
                    color = scheme.onSurface,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.sp
                )
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    val presets = listOf(
                        "Play Store" to "com.android.vending",
                        "Amazon Appstore" to "com.amazon.venezia",
                        "Samsung Galaxy" to "com.sec.android.app.samsungapps",
                        "F-Droid" to "org.fdroid.fdroid"
                    )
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
                    label = { Text("Custom store package", fontSize = 12.sp) },
                    placeholder = { Text("com.android.vending", fontSize = 12.5.sp) },
                    shape = RoundedCornerShape(16.dp),
                    textStyle = TextStyle(color = scheme.onSurface, fontSize = 13.sp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = scheme.primary,
                        unfocusedBorderColor = scheme.outline.copy(alpha = 0.65f),
                        cursorColor = scheme.primary,
                        focusedContainerColor = Color.Transparent,
                        unfocusedContainerColor = Color.Transparent
                    )
                )
                Spacer(Modifier.height(10.dp))
                Text(
                    "Reports the target store package above. " +
                        "Patches app-owned methods that call PackageManager.getInstallerPackageName, " +
                        "PackageManager.getInstallSourceInfo / InstallSourceInfo getters, or read " +
                        "PackageInfo.installerPackageName so they report the Play Store package. " +
                        "Inline boolean checks, code outside the APK, and server-side checks are not changed.\n\n" +
                        "PairIP-protected APKs also enforce their own local installer, signature and " +
                        "licensing checks in bundled com.pairip.* classes. Select the PairIP Guard and " +
                        "PairIP Native findings (or keep Select all on) to patch those too.",
                    color = scheme.onSurfaceVariant,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp
                )
            }
            } // if (expanded)
        }
    }
}

@Composable
private fun PatchContent(
    results: List<AnalysisResult>,
    plan: Map<String, ApkPatcher.PlannedPatch>,
    selected: Map<String, Boolean>,
    autoSelectAll: Boolean,
    spoofInstallSource: Boolean,
    profile: AppProfile?,
    appInfo: AppInfo?,
    targetName: String?,
    isImporting: Boolean,
    isScanning: Boolean,
    hasScanned: Boolean,
    renameLabel: String,
    packageId: String,
    isPatching: Boolean,
    patchStatus: String?,
    patchedApkPath: String?,
    patchReport: ApkPatcher.PatchReport?,
    errorMessage: String?,
    isHistoryView: Boolean,
    onRenameLabelChange: (String) -> Unit,
    onPackageIdChange: (String) -> Unit,
    onSpoofInstallSourceChange: (Boolean) -> Unit,
    installerTarget: String,
    onInstallerTargetChange: (String) -> Unit,
    onToggleSelect: (AnalysisResult) -> Unit,
    onSelectAll: (Boolean) -> Unit,
    onToggleGroup: (List<AnalysisResult>) -> Unit,
    onRequestPatch: (List<AnalysisResult>) -> Unit,
    onInstall: () -> Unit,
    onShareReport: () -> Unit,
    onExportReport: () -> Unit,
    onShareApk: () -> Unit,
    onExportApk: () -> Unit,
    onCancelScan: () -> Unit,
    onReset: () -> Unit,
    onDismissError: () -> Unit,
    onOpenScan: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val patchable = results.filter { isAutoPatchable(it, profile) }
    val installerFindings = patchable.filter { it.type == AnalysisResult.Type.INSTALL_SOURCE }
    val manual = results.size - patchable.size
    fun isSelected(r: AnalysisResult): Boolean =
        isFindingSelected(r, profile, selected, autoSelectAll, spoofInstallSource)
    val chosen = patchable.filter { isSelected(it) }
    // Group the patchable findings by category so the user can select a whole
    // defense layer (PairIP, license, tamper checks, …) with one tap instead of
    // ticking every individual card.
    val patchGroups = currentPatchGroups()
        .map { group -> group to patchable.filter { it.type in group.types } }
        .filter { it.second.isNotEmpty() }
    val chosenRunnable = chosen.isNotEmpty() && chosen.all { isAutoPatchable(it, profile) }
    val currentLabel = appInfo?.label?.takeIf { it.isNotBlank() } ?: targetName
    val trimmedRename = renameLabel.trim()
    val renameActive = trimmedRename.isNotEmpty() && trimmedRename != currentLabel
    val currentPackage = appInfo?.packageName
    val trimmedPackage = packageId.trim()
    val packageActive = trimmedPackage.isNotEmpty() && trimmedPackage != currentPackage
    val packageError = if (trimmedPackage.isEmpty()) null else ManifestRenamer.packageNameError(trimmedPackage)
    val canEdit = !isHistoryView && appInfo != null && !isImporting && !isScanning && !isPatching
    var renameExpanded by remember { mutableStateOf(true) }
    var packageExpanded by remember { mutableStateOf(true) }
    val canPatchNow = canEdit && packageError == null && (
        chosenRunnable ||
            (chosen.isEmpty() && (renameActive || packageActive))
        )

    Box(Modifier.fillMaxSize()) {
    LazyColumn(
        state = rememberLazyListState(),
        modifier = Modifier
            .fillMaxSize()
            .imePadding()
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
        Spacer(Modifier.height(8.dp))
        SectionLabel("Applied patches")
        Spacer(Modifier.height(8.dp))
        if (patchedApkPath != null) {
            PatchedCard(patchedApkPath, onInstall, onShareApk, onExportApk)
            Spacer(Modifier.height(10.dp))
        }
        if (isPatching) {
            PatchProgress(patchStatus ?: "Patching…")
            if (patchReport != null) {
                Spacer(Modifier.height(8.dp))
                PatchReportCard(
                    report = patchReport,
                    onShare = onShareReport,
                    onExport = onExportReport
                )
            }
        } else if (patchReport != null) {
            PatchReportCard(
                report = patchReport,
                onShare = onShareReport,
                onExport = onExportReport
            )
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
                            "Choose findings below and tap Patch app. The patched APK plus Copy / Share / Export report actions appear here once patching finishes."
                        },
                        color = scheme.onSurfaceVariant,
                        fontSize = 12.sp,
                        lineHeight = 17.sp
                    )
                }
            }
        }
        }
        item {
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
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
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
                    }
                    TextButton(onClick = { renameExpanded = !renameExpanded }) {
                        Text(
                            if (renameExpanded) "Collapse" else "Expand",
                            color = scheme.onSurfaceVariant,
                            fontWeight = FontWeight.Bold,
                            fontSize = 11.sp
                        )
                    }
                }
                if (renameExpanded) {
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
                        color = Orange(),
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
                } // if (renameExpanded)
            }
        }

        }
        item {
        Spacer(Modifier.height(18.dp))
        SectionLabel("Change package ID")
        Spacer(Modifier.height(6.dp))
        Text(
            "Optional · rewrites the package attribute in AndroidManifest.xml on the base APK and every split, then re-signs. Data stays under the new ID, so the app installs alongside the original and starts with fresh app data. The old name is not migrated, and code, shortcuts, deep links, backup rules or license checks that hardcode the old ID can break.",
            color = Orange(),
            fontSize = 11.5.sp,
            lineHeight = 16.sp
        )
        Spacer(Modifier.height(8.dp))
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outline.copy(alpha = 0.55f)),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(14.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            "New package ID",
                            color = scheme.onSurface,
                            fontWeight = FontWeight.Bold,
                            fontSize = 13.5.sp
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            "Current package: ${currentPackage ?: "unknown"}",
                            color = scheme.onSurfaceVariant,
                            fontSize = 11.5.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    TextButton(onClick = { packageExpanded = !packageExpanded }) {
                        Text(
                            if (packageExpanded) "Collapse" else "Expand",
                            color = scheme.onSurfaceVariant,
                            fontWeight = FontWeight.Bold,
                            fontSize = 11.sp
                        )
                    }
                }
                if (packageExpanded) {
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = packageId,
                    onValueChange = onPackageIdChange,
                    enabled = canEdit,
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = {
                        Text(
                            "com.example.yourname.app",
                            color = scheme.onSurfaceVariant,
                            fontSize = 12.5.sp
                        )
                    },
                    singleLine = true,
                    isError = packageError != null,
                    shape = RoundedCornerShape(16.dp),
                    textStyle = TextStyle(color = scheme.onSurface, fontSize = 13.sp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = scheme.primary,
                        unfocusedBorderColor = scheme.outline.copy(alpha = 0.65f),
                        disabledBorderColor = scheme.outline.copy(alpha = 0.35f),
                        errorBorderColor = Red(),
                        cursorColor = scheme.primary,
                        focusedContainerColor = Color.Transparent,
                        unfocusedContainerColor = Color.Transparent,
                        disabledContainerColor = Color.Transparent
                    )
                )
                if (isHistoryView) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "History view · reload the APK to change the package ID.",
                        color = Orange(),
                        fontSize = 11.sp
                    )
                } else if (appInfo == null && !isImporting) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Import an APK first to change its package ID.",
                        color = scheme.onSurfaceVariant,
                        fontSize = 11.sp
                    )
                }
                if (packageError != null) {
                    Spacer(Modifier.height(6.dp))
                    Text(packageError, color = Red(), fontSize = 11.sp)
                } else if (trimmedPackage.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        if (packageActive) {
                            "Will rewrite the manifest package to $trimmedPackage on the base APK and all splits. If a split targetSdk/namespace depends on the old ID, installation may fail; verify with apksigner/aapt2 first."
                        } else {
                            "Same as the current package ID."
                        },
                        color = if (packageActive) Orange() else scheme.onSurfaceVariant,
                        fontWeight = if (packageActive) FontWeight.SemiBold else FontWeight.Normal,
                        fontSize = 11.sp,
                        lineHeight = 15.sp
                    )
                }
                } // if (packageExpanded)
            }
        }

        }
        item {
        Spacer(Modifier.height(18.dp))
        InstallSourceCard(
            checked = spoofInstallSource,
            detected = installerFindings.size,
            canEdit = canEdit,
            targetPackage = installerTarget,
            onTargetChange = onInstallerTargetChange,
            onChange = onSpoofInstallSourceChange
        )

        }
        item {
        Spacer(Modifier.height(18.dp))
        SectionLabel("Patch app")
        Spacer(Modifier.height(6.dp))
        Text(
            "Pick the patchable findings to rewrite. The APK is re-signed with the test key, so uninstall the original app before installing the patched build.",
            color = scheme.onSurfaceVariant,
            fontSize = 12.5.sp,
            lineHeight = 18.sp
        )
        }
        if (isImporting) {
            item { PatchProgress("Loading app info…") }
        } else if (isScanning) {
            item { PatchProgress(patchStatus ?: "Scanning APK…") }
        } else if (!hasScanned && !isHistoryView) {
            item {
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
            }
        } else if (patchable.isEmpty()) {
            item {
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
            }
        } else {
            item {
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
            if (patchGroups.isNotEmpty()) {
                Spacer(Modifier.height(10.dp))
                Text(
                    "Quick groups · tap to select a whole layer, then patch",
                    color = scheme.onSurfaceVariant,
                    fontSize = 11.5.sp
                )
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    patchGroups.forEach { (group, findings) ->
                        PatchGroupChip(
                            label = group.label,
                            color = group.color,
                            total = findings.size,
                            selectedCount = findings.count { isSelected(it) },
                            enabled = canEdit,
                            onClick = { onToggleGroup(findings) }
                        )
                        Spacer(Modifier.width(8.dp))
                    }
                }
            }
            } // patch-controls item
            items(patchable, key = { it.methodSignature }) { r ->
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
                                    color = if (planned != null && !planned.applicable) Orange() else scheme.onSurfaceVariant,
                                    fontSize = 10.5.sp,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }
            if (manual > 0) {
                item {
                Text(
                    "$manual finding(s) need manual steps. See the Scan tab.",
                    color = scheme.onSurfaceVariant,
                    fontSize = 11.5.sp
                )
                }
            }
        }

        if (isHistoryView) {
            item {
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                border = BorderStroke(1.dp, scheme.outline.copy(alpha = 0.55f)),
                colors = CardDefaults.outlinedCardColors(containerColor = Orange().copy(alpha = 0.10f))
            ) {
                Text(
                    "HISTORY VIEW · The APK is not loaded. Reload or rescan it from Scan before patching.",
                    color = Orange(),
                    fontSize = 11.5.sp,
                    modifier = Modifier.fillMaxWidth().padding(12.dp)
                )
            }
            }
        }
        if (profile != null && !profile.dexPatchable && !chosenRunnable) {
            item {
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                border = BorderStroke(1.dp, scheme.outline.copy(alpha = 0.55f)),
                colors = CardDefaults.outlinedCardColors(containerColor = Orange().copy(alpha = 0.08f))
            ) {
                Text(
                    "${profile.label}: dex auto-patching does not apply to this app. Engine-patchable findings (such as managed .NET gate methods) and app rename can still be applied; other findings need the manual steps from the Scan tab.",
                    color = Orange(),
                    fontSize = 11.5.sp,
                    modifier = Modifier.fillMaxWidth().padding(12.dp)
                )
            }
            }
        }

        if (errorMessage != null) {
            item { ErrorCard(errorMessage, onDismissError) }
        }
        item { Spacer(Modifier.height(112.dp)) }
    }
    Box(
        modifier = Modifier
            .align(Alignment.BottomCenter)
            .fillMaxWidth()
            .background(scheme.background)
            .imePadding()
            .padding(horizontal = 16.dp, vertical = 10.dp)
    ) {
        Column(Modifier.fillMaxWidth()) {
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
                    chosen.isNotEmpty() && renameActive && packageActive -> "Patch app (${chosen.size}) + rename + new ID"
                    chosen.isNotEmpty() && renameActive -> "Patch app (${chosen.size}) + rename"
                    chosen.isNotEmpty() && packageActive -> "Patch app (${chosen.size}) + new ID"
                    chosen.isNotEmpty() -> "Patch app (${chosen.size})"
                    renameActive && packageActive -> "Rename + change package ID"
                    renameActive -> "Rename app"
                    packageActive -> "Change package ID"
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
        }
    }
    } // outer Box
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

/**
 * A tappable chip for one patch group. Shows how many findings in the group are
 * selected (e.g. "2/3") and is filled once the whole group is selected, so the
 * user can toggle an entire defense layer with one tap.
 */
@Composable
private fun PatchGroupChip(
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
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            label,
            color = if (active) color else MaterialTheme.colorScheme.onSurfaceVariant,
            fontWeight = FontWeight.Bold,
            fontSize = 11.5.sp
        )
        Spacer(Modifier.width(6.dp))
        Text(
            "$selectedCount/$total",
            color = if (active) color else MaterialTheme.colorScheme.onSurfaceVariant,
            fontWeight = FontWeight.Bold,
            fontSize = 10.5.sp
        )
    }
}

@Composable
private fun HistoryNotice(canReload: Boolean, onReload: () -> Unit) {
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f)),
        colors = CardDefaults.outlinedCardColors(containerColor = Orange().copy(alpha = 0.10f))
    ) {
        Column(Modifier.fillMaxWidth().padding(12.dp)) {
            Text(
                "HISTORY VIEW · The APK is not loaded. Reload it to auto-patch, or tap NEW and select a file.",
                color = Orange(),
                fontSize = 11.5.sp
            )
            Spacer(Modifier.height(8.dp))
            if (canReload) {
                Button(
                    onClick = onReload,
                    modifier = Modifier.fillMaxWidth().height(42.dp),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = Orange(),
                        contentColor = Color(0xFF1A0E00)
                    )
                ) {
                    Text("Reload APK & scan", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                }
            } else {
                Text(
                    "No saved file link for this scan. Tap NEW and select it again.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 10.5.sp
                )
            }
        }
    }
}

@Composable
private fun ProfileBanner(profile: AppProfile) {
    val accent = if (profile.dexPatchable) Teal() else Orange()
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
    val accent = Teal()
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current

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
                            Toast.makeText(context, "Copied commands", Toast.LENGTH_SHORT).show()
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
private fun PatchedCard(
    path: String,
    onInstall: () -> Unit,
    onShareApk: () -> Unit,
    onExportApk: () -> Unit
) {
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f)),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Text(
                "Patched APK ready",
                color = Gold(),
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
                colors = ButtonDefaults.buttonColors(containerColor = Gold(), contentColor = Color(0xFF1A1400))
            ) {
                Text("Install patched APK", fontWeight = FontWeight.Bold, fontSize = 13.sp)
            }
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = onShareApk,
                    modifier = Modifier.weight(1f).height(42.dp),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Text(
                        "Share APK",
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 12.5.sp
                    )
                }
                OutlinedButton(
                    onClick = onExportApk,
                    modifier = Modifier.weight(1f).height(42.dp),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Text(
                        "Export APK",
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 12.5.sp
                    )
                }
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
            Text("Error", color = Red(), fontWeight = FontWeight.Bold, fontSize = 12.sp)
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
    autoPatchable: Boolean = r.patchable,
    onToggleSelect: (() -> Unit)? = null,
    onCustomRvaPatch: ((AnalysisResult, String, String) -> Unit)? = null
) {
    var expanded by remember(r.methodSignature) { mutableStateOf(false) }
    val color = typeColor(r.type)
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current

    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, color.copy(alpha = 0.30f)),
        colors = CardDefaults.outlinedCardColors(containerColor = color.copy(alpha = 0.06f))
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                TypeBadge(r.type, color)
                if (r.thirdParty) {
                    Spacer(Modifier.width(6.dp))
                    Box(
                        Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .background(Orange().copy(alpha = 0.18f))
                            .padding(horizontal = 6.dp, vertical = 2.dp)
                    ) {
                        Text(
                            "THIRD-PARTY · MANUAL",
                            color = Orange(),
                            fontWeight = FontWeight.Bold,
                            fontSize = 10.5.sp,
                            letterSpacing = 0.4.sp
                        )
                    }
                }
                Spacer(Modifier.weight(1f))
                Text("${r.confidence}%", color = color, fontWeight = FontWeight.Bold, fontSize = 13.sp)
            }

            if (autoPatchable && onToggleSelect != null) {
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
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
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(6.dp))
            Text(
                r.description,
                modifier = Modifier.animateContentSize(),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 12.5.sp,
                lineHeight = 17.sp,
                maxLines = if (expanded) Int.MAX_VALUE else 3,
                overflow = TextOverflow.Ellipsis
            )

            Spacer(Modifier.height(10.dp))
            LinearProgressIndicator(
                progress = { r.confidence / 100f },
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
                        autoPatchable -> "How to patch"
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
                    val pColor = if (plan.applicable) Green() else Red()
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
                            if (plan.before.isNotBlank() && plan.after.isNotBlank()) {
                                Spacer(Modifier.height(8.dp))
                                Text(
                                    "Before",
                                    color = pColor,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 10.sp,
                                    letterSpacing = 0.5.sp
                                )
                                Spacer(Modifier.height(2.dp))
                                Text(
                                    plan.before,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 10.sp
                                )
                                Spacer(Modifier.height(6.dp))
                                Text(
                                    "After",
                                    color = pColor,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 10.sp,
                                    letterSpacing = 0.5.sp
                                )
                                Spacer(Modifier.height(2.dp))
                                Text(
                                    plan.after,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 10.sp
                                )
                            }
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
                    val hasCommand = step.contains('`')
                    Row(Modifier.fillMaxWidth().padding(bottom = 6.dp)) {
                        Text(
                            "${index + 1}.",
                            color = MaterialTheme.colorScheme.primary,
                            fontFamily = FontFamily.Monospace,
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
                                clipboard.setText(
                                    AnnotatedString(
                                        commands.ifEmpty { listOf(step) }.joinToString("\n")
                                    )
                                )
                                Toast.makeText(
                                    context,
                                    if (commands.isEmpty()) "Copied step" else "Copied command",
                                    Toast.LENGTH_SHORT
                                ).show()
                            }) {
                                Text(
                                    "Copy",
                                    color = MaterialTheme.colorScheme.primary,
                                    fontWeight = FontWeight.Bold,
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

                TextButton(onClick = {
                    clipboard.setText(AnnotatedString(copyText(r)))
                    Toast.makeText(context, "Copied steps", Toast.LENGTH_SHORT).show()
                }) {
                    Text(
                        "Copy steps",
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 11.5.sp
                    )
                }

                TextButton(onClick = {
                    clipboard.setText(AnnotatedString(FridaHookGenerator.generate(r)))
                    Toast.makeText(context, "Copied Frida hook", Toast.LENGTH_SHORT).show()
                }) {
                    Text(
                        "Copy Frida hook",
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.Bold,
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
                        "Custom RVA patch",
                        color = MaterialTheme.colorScheme.onSurface,
                        fontWeight = FontWeight.Bold,
                        fontSize = 12.5.sp
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "Write raw bytes at a virtual address in ${r.assetPath} (for example from Ghidra). Bytes are applied as-is when you patch — double-check the target instruction.",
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
                        label = { Text("RVA (hex)", fontSize = 12.sp) },
                        placeholder = { Text("0x1A2B0", fontSize = 12.5.sp) },
                        shape = RoundedCornerShape(16.dp)
                    )
                    Spacer(Modifier.height(6.dp))
                    OutlinedTextField(
                        value = rvaBytesText,
                        onValueChange = { rvaBytesText = it },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        label = { Text("Patch bytes (hex)", fontSize = 12.sp) },
                        placeholder = { Text("31 C0 C3", fontSize = 12.5.sp) },
                        shape = RoundedCornerShape(16.dp)
                    )
                    if (rvaError != null) {
                        Spacer(Modifier.height(4.dp))
                        Text(rvaError ?: "", color = Red(), fontSize = 11.sp)
                    }
                    Spacer(Modifier.height(6.dp))
                    Button(
                        onClick = {
                            val rvaOk = rvaText.trim().removePrefix("0x").toLongOrNull(16) != null
                            val bytesOk = PairIpNativePatcher.parseHexBytes(rvaBytesText) != null
                            if (!rvaOk || !bytesOk) {
                                rvaError = "Enter a hex RVA and non-empty even-length hex bytes."
                            } else {
                                rvaError = null
                                onCustomRvaPatch(r, rvaText.trim(), rvaBytesText.trim())
                            }
                        },
                        modifier = Modifier.fillMaxWidth().height(44.dp),
                        shape = RoundedCornerShape(22.dp)
                    ) {
                        Text("Apply RVA patch", fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                    }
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
    AnalysisResult.Type.PAIRIP_GUARD -> "PAIRIP LICENSE"
    AnalysisResult.Type.PAIRIP_NATIVE -> "PAIRIP NATIVE"
    AnalysisResult.Type.TRACKER_CALL -> "TRACKER / ADS"
    AnalysisResult.Type.INSTALL_SOURCE -> "INSTALL SOURCE"
    AnalysisResult.Type.TAMPER_CHECK -> "TAMPER CHECK"
    AnalysisResult.Type.PROMOTED_CONTENT -> "PROMOTED CONTENT"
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

@Composable
private fun typeColor(type: AnalysisResult.Type): Color = when (type) {
    AnalysisResult.Type.PAIRIP_GUARD -> Purple()
    AnalysisResult.Type.PAIRIP_NATIVE -> Indigo()
    AnalysisResult.Type.TRACKER_CALL -> Blue()
    AnalysisResult.Type.INSTALL_SOURCE -> Teal()
    AnalysisResult.Type.TAMPER_CHECK -> Red()
    AnalysisResult.Type.PROMOTED_CONTENT -> Pink()
    AnalysisResult.Type.ROOT_GATE -> Gold()
    AnalysisResult.Type.BILLING_GATE -> Purple()
    AnalysisResult.Type.PREF_GATE -> Teal()
    AnalysisResult.Type.NETWORK_VERIFY -> Red()
    AnalysisResult.Type.FLAG_TOGGLE -> Green()
    AnalysisResult.Type.BRANCH_GATE -> Blue()
    AnalysisResult.Type.OBSCURED_LOGIC -> Orange()
    AnalysisResult.Type.PREMIUM_CHECK -> Accent()
    AnalysisResult.Type.LICENSE_GATE -> Blue()
    AnalysisResult.Type.COROUTINE_GATE -> Teal()
    AnalysisResult.Type.ENCRYPTED_CONFIG -> Orange()
    AnalysisResult.Type.WEB_GATE -> Pink()
    AnalysisResult.Type.HERMES_GATE -> Indigo()
    AnalysisResult.Type.NATIVE_GATE -> Purple()
    AnalysisResult.Type.RESOURCE_GATE -> Gold()
    AnalysisResult.Type.UNITY_METADATA -> Green()
    AnalysisResult.Type.FLUTTER_SNAPSHOT -> Blue()
    AnalysisResult.Type.XAMARIN_ASSEMBLY -> Teal()
    AnalysisResult.Type.GODOT_SCRIPT -> Orange()
    AnalysisResult.Type.UNREAL_PAK -> Lime()
}
