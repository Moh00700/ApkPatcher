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
import androidx.compose.foundation.layout.fillMaxHeight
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
import androidx.compose.runtime.rememberCoroutineScope
import kotlinx.coroutines.launch
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import android.content.ClipData
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.platform.toClipEntry
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.apkpatcher.InstalledAppItem
import androidx.compose.ui.res.stringResource
import com.apkpatcher.R
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.AppInfo
import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.analyzer.FridaHookGenerator
import com.apkpatcher.analyzer.PairIpNativePatcher
import com.apkpatcher.analyzer.TamperRisk
import com.apkpatcher.data.local.ScanRecord
import com.apkpatcher.patcher.ApkPatcher
import com.apkpatcher.patcher.ManifestRenamer
import java.util.Locale
import com.apkpatcher.ui.QuickFilter
import com.apkpatcher.ui.SortMode
import com.apkpatcher.ui.PatchGroup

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
    // Default (no explicit user choice): pre-check only analyzer-recommended
    // gates. The master toggle gates that recommendation; collateral findings
    // stay unchecked unless tapped, preset-selected, or Select-all is used.
    return selected[r.methodSignature] ?: (autoSelectAll && isRecommendedGate(r))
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
    learnPerPackage: Boolean = true,
    learnedPackageCount: Int = 0,
    confettiEnabled: Boolean = true,
    backgroundEffect: BackgroundEffect = BackgroundEffect.CONFETTI,
    particleSizeScale: Float = 1f,
    particleGlowScale: Float = 1f,
    appVersion: String = "",
    scanKey: Long = 0,
    scanElapsedMs: Long = 0,
    scanPhase: String = "",
    scanProgress: Float = 0f,
    batteryAwareParticles: Boolean = true,
    batteryLevelPercent: Int = 100,
    batteryCharging: Boolean = false,
    powerSaveMode: Boolean = false,
    hapticsEnabled: Boolean = true,
    selectedFindings: MutableMap<String, Boolean>,
    isHistoryView: Boolean = false,
    canReloadHistory: Boolean = false,
    themeMode: ThemeMode = ThemeMode.CLASSIC,
    themeStyle: ThemeStyle = ThemeStyle.DARK,
    dynamicColor: Boolean = false,
    onThemeModeChange: (ThemeMode) -> Unit = {},
    onThemeStyleChange: (ThemeStyle) -> Unit = {},
    onDynamicColorChange: (Boolean) -> Unit = {},
    onPickApk: () -> Unit,
    onScan: () -> Unit = {},
    onCancelScan: () -> Unit,
    onRenameLabelChange: (String) -> Unit = {},
    onPackageIdChange: (String) -> Unit = {},
    onAutoPatch: (List<AnalysisResult>, String?, String?, String) -> Unit,
    onInstall: () -> Unit,
    onShareReport: () -> Unit = {},
    onExportReport: () -> Unit = {},
    onExportReportJson: () -> Unit = {},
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
    onLearnPerPackageChange: (Boolean) -> Unit = {},
    onClearPackageMemory: () -> Unit = {},
    onBatteryAwareParticlesChange: (Boolean) -> Unit = {},
    onHapticsChange: (Boolean) -> Unit = {},
    onExportDiagnostics: () -> Unit = {},
    onResetSettings: () -> Unit = {},
    splits: List<com.apkpatcher.util.SplitChoice> = emptyList(),
    onToggleSplit: (String, Boolean) -> Unit = { _, _ -> },
    onConfettiChange: (Boolean) -> Unit = {},
    onBackgroundEffectChange: (BackgroundEffect) -> Unit = {},
    onParticleSizeChange: (Float) -> Unit = {},
    onParticleGlowChange: (Float) -> Unit = {},
    onIncludeThirdPartyChange: (Boolean) -> Unit = {},
    onOpenInstallSettings: () -> Unit = {},
    onClearCache: () -> Unit = {},
    onRefreshCacheSize: () -> Unit = {},
    onLoadInstalledApps: () -> Unit = {},
    onPickInstalledApp: (String) -> Unit = {},
    keystoreFileName: String? = null,
    keystoreActive: Boolean = false,
    keystoreFingerprint: String? = null,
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
    var findSignal by rememberSaveable { mutableIntStateOf(0) }
    var pendingPatch by remember(scanKey) { mutableStateOf<List<AnalysisResult>?>(null) }
    var pendingRename by remember(scanKey) { mutableStateOf<String?>(null) }
    var pendingPackage by remember(scanKey) { mutableStateOf<String?>(null) }
    var pendingInstallerTarget by remember(scanKey) { mutableStateOf<String?>(null) }
    // Selection lives in the ViewModel (survives rotation); the ViewModel
    // clears it whenever scanKey advances for a new scan/session.
    val selected: MutableMap<String, Boolean> = selectedFindings
    val appHaptics = rememberAppHaptics(hapticsEnabled)
    val batteryPolicy = remember(
        batteryAwareParticles, batteryLevelPercent, batteryCharging, powerSaveMode
    ) {
        particleBatteryPolicy(
            BatterySnapshot(batteryLevelPercent, batteryCharging, powerSaveMode),
            batteryAwareParticles
        )
    }

    fun isChosen(r: AnalysisResult): Boolean =
        isFindingSelected(r, profile, selected, autoSelectAll, spoofInstallSource)

    val requestPatch: (List<AnalysisResult>) -> Unit = { chosen ->
        val currentLabel = appInfo?.label?.takeIf { it.isNotBlank() } ?: targetName
        val newName = renameLabel.trim().takeIf { it.isNotEmpty() && it != currentLabel }
        val newPkg = packageId.trim().takeIf { it.isNotEmpty() && it != appInfo?.packageName }
        if (chosen.isNotEmpty() || newName != null || newPkg != null) {
            // Always confirm with a summary of what will be patched.
            pendingPatch = chosen
            pendingRename = newName
            pendingPackage = newPkg
            pendingInstallerTarget = installerTarget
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

    // Presets replace the whole selection with their bundle (risky and
    // install-source findings excluded by presetSelection's rules).
    val applyPreset: (PatchPreset) -> Unit = { preset ->
        val sigs = presetSelection(preset, results) { isAutoPatchable(it, profile) }
        // Write explicit true/false for every other patchable finding:
        // merely clearing the map falls back to autoSelectAll in
        // isFindingSelected, which would leave everything selected.
        // Install-source findings stay untouched (governed by the spoof switch).
        results.forEach { r ->
            if (isAutoPatchable(r, profile) && r.type != AnalysisResult.Type.INSTALL_SOURCE) {
                selected[r.methodSignature] = r.methodSignature in sigs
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

    // Shared tab actions for the bottom bar (phones) and side rail (expanded).
    val onStartTab: () -> Unit = {
        showSettings = false
        currentTab = BottomTab.START
    }
    val onScanTabAction: () -> Unit = {
        showSettings = false
        currentTab = BottomTab.SCAN
        findSignal++
    }
    val onPatchTab: () -> Unit = {
        showSettings = false
        currentTab = BottomTab.PATCH
    }
    val onHistoryTab: () -> Unit = {
        showSettings = false
        currentTab = BottomTab.HISTORY
    }
    val onSettingsTab: () -> Unit = {
        showSettings = true
    }
    val windowWidth = with(LocalDensity.current) {
        LocalWindowInfo.current.containerSize.width.toDp()
    }
    val isExpanded = windowWidth >= 600.dp

    // No Scaffold bottomBar: the phone navbar is overlaid inside the content
    // Box below so its transparent pill truly shows the page/particles
    // behind it (the Scaffold slot paints its own background).
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background
    ) { padding ->
        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            if (isExpanded) {
                SideNavRail(
                    selected = selectedTab,
                    onStart = onStartTab,
                    onScanTab = onScanTabAction,
                    onPatch = onPatchTab,
                    onHistory = onHistoryTab,
                    onSettings = onSettingsTab,
                    patchCount = results.count { isChosen(it) },
                    modifier = Modifier.fillMaxHeight()
                )
            }
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight()
            ) {
            AmbientBackground(
                Modifier.fillMaxSize(),
                enabled = confettiEnabled,
                effect = backgroundEffect,
                sizeScale = particleSizeScale,
                glowScale = particleGlowScale,
                batteryPolicy = batteryPolicy
            )
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .background(Color.Transparent)
                    // Reserve space for the overlaid navbar (phones only) so
                    // scrollable content is not hidden behind the pill. The
                    // Scaffold padding already insets for the system bars,
                    // so a fixed reserve above the pill height is enough.
                    .padding(bottom = if (!isExpanded) 100.dp else 0.dp)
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
                        learnPerPackage = learnPerPackage,
                        learnedPackageCount = learnedPackageCount,
                        batteryAwareParticles = batteryAwareParticles,
                        batteryLevelPercent = batteryLevelPercent,
                        batteryCharging = batteryCharging,
                        powerSaveMode = powerSaveMode,
                        hapticsEnabled = hapticsEnabled,
                        confettiEnabled = confettiEnabled,
                        backgroundEffect = backgroundEffect,
                        particleSizeScale = particleSizeScale,
                        particleGlowScale = particleGlowScale,
                        includeThirdParty = includeThirdParty,
                        appVersion = appVersion,
                        themeMode = themeMode,
                        themeStyle = themeStyle,
                        dynamicColor = dynamicColor,
                        onThemeModeChange = onThemeModeChange,
                        onThemeStyleChange = onThemeStyleChange,
                        onDynamicColorChange = onDynamicColorChange,
                        onAutoSelectAllChange = onAutoSelectAllChange,
                        onSaveHistoryChange = onSaveHistoryChange,
                        onLearnPerPackageChange = onLearnPerPackageChange,
                        onClearPackageMemory = onClearPackageMemory,
                        onBatteryAwareParticlesChange = onBatteryAwareParticlesChange,
                        onHapticsChange = onHapticsChange,
                        onExportDiagnostics = onExportDiagnostics,
                        onResetSettings = onResetSettings,
                        onConfettiChange = onConfettiChange,
                        onBackgroundEffectChange = onBackgroundEffectChange,
                        onParticleSizeChange = onParticleSizeChange,
                        onParticleGlowChange = onParticleGlowChange,
                        onIncludeThirdPartyChange = onIncludeThirdPartyChange,
                        onOpenInstallSettings = onOpenInstallSettings,
                        cacheSizeLabel = if (cacheSizeBytes <= 0) "0 B" else workflowSizeLabel(cacheSizeBytes),
                        onClearCache = onClearCache,
                        keystoreFileName = keystoreFileName,
                        keystoreActive = keystoreActive,
                        keystoreFingerprint = keystoreFingerprint,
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
                        isHistoryView = isHistoryView,
                        onPickApk = onPickApk,
                        onDismissError = onDismissError,
                        onOpenCurrent = { currentTab = BottomTab.SCAN },
                        installedApps = installedApps,
                        isLoadingInstalledApps = isLoadingInstalledApps,
                        onLoadInstalledApps = onLoadInstalledApps,
                        onPickInstalledApp = onPickInstalledApp,
                        splits = splits,
                        onToggleSplit = onToggleSplit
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
                            onToggleSelect = { r ->
                            appHaptics(AppHaptic.SELECT)
                            selected[r.methodSignature] = !isChosen(r)
                        },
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
                            onApplyPreset = applyPreset,
                            onRequestPatch = requestPatch,
                            onInstall = onInstall,
                            onShareReport = onShareReport,
                            onExportReport = onExportReport,
                            onExportReportJson = onExportReportJson,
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
                        scanElapsedMs = scanElapsedMs,
                        scanPhase = scanPhase,
                        scanProgress = scanProgress,
                        hapticsEnabled = hapticsEnabled,
                        findSignal = findSignal,
                        isHistoryView = isHistoryView,
                        canReloadHistory = canReloadHistory,
                        onReloadHistory = onReloadHistory,
                        onPickApk = onPickApk,
                        onScan = onScan,
                        onCancelScan = onCancelScan,
                        onToggleSelect = { r ->
                            appHaptics(AppHaptic.SELECT)
                            selected[r.methodSignature] = !isChosen(r)
                        },
                        onOpenPatch = { currentTab = BottomTab.PATCH },
                        onCustomRvaPatch = applyCustomRva,
                        onReset = resetToStart,
                        onDismissError = onDismissError
                    )
                }
            }
            if (!isExpanded) {
                Box(
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .fillMaxWidth()
                ) {
                    BottomNav(
                        selected = selectedTab,
                        onStart = onStartTab,
                        onScanTab = onScanTabAction,
                        onPatch = onPatchTab,
                        onHistory = onHistoryTab,
                        onSettings = onSettingsTab,
                        patchCount = results.count { isChosen(it) }
                    )
                }
            }
            }
        }
    }

    pendingPatch?.let { chosen ->
        PatchSummaryDialog(
            findings = chosen,
            plan = plan,
            renameTo = pendingRename,
            newPackage = pendingPackage,
            spoofInstallSource = spoofInstallSource,
            onConfirm = {
                appHaptics(AppHaptic.CONFIRM)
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

@Composable
private fun presetColor(preset: PatchPreset): Color = when (preset) {
    PatchPreset.UNLOCK_PREMIUM -> purpleColor()
    PatchPreset.REMOVE_ADS -> blueColor()
    PatchPreset.BYPASS_PROTECTIONS -> redColor()
    PatchPreset.EVERYTHING -> accentColor()
}

@Composable
private fun currentPatchGroups(): List<PatchGroup> = listOf(
    PatchGroup(
        "PairIP",
        purpleColor(),
        setOf(AnalysisResult.Type.PAIRIP_GUARD, AnalysisResult.Type.PAIRIP_NATIVE)
    ),
    PatchGroup("License", blueColor(), setOf(AnalysisResult.Type.LICENSE_GATE)),
    PatchGroup("Tamper / signature", redColor(), setOf(AnalysisResult.Type.TAMPER_CHECK)),
    PatchGroup("Install source", tealColor(), setOf(AnalysisResult.Type.INSTALL_SOURCE)),
    PatchGroup(
        "Trackers / ads",
        indigoColor(),
        setOf(AnalysisResult.Type.TRACKER_CALL, AnalysisResult.Type.PROMOTED_CONTENT)
    ),
    PatchGroup(
        "Premium gates",
        goldColor(),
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
                    .clip(RoundedCornerShape(12.dp))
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
                .clip(RoundedCornerShape(12.dp))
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
        Text(title, color = scheme.onSurfaceVariant, fontWeight = FontWeight.Bold, fontSize = 13.sp)
    }
}

@Composable
fun SectionLabel(text: String) {
    Text(
        text,
        modifier = Modifier.semantics { heading() },
        color = MaterialTheme.colorScheme.onSurface,
        style = MaterialTheme.typography.titleMedium.copy(fontSize = 15.sp, fontWeight = FontWeight.Bold)
    )
}

@Composable
private fun CircleIconButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    contentDescription: String? = null,
    content: @Composable () -> Unit
) {
    Box(
        modifier = modifier
            .size(48.dp)
            .clip(RoundedCornerShape(50.dp))
            .background(MaterialTheme.colorScheme.surfaceVariant)
            .clickable(onClick = onClick)
            .then(
                if (contentDescription != null) {
                    Modifier.semantics { this.contentDescription = contentDescription }
                } else {
                    Modifier
                }
            ),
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
    isHistoryView: Boolean,
    onPickApk: () -> Unit,
    onDismissError: () -> Unit,
    onOpenCurrent: () -> Unit,
    installedApps: List<InstalledAppItem> = emptyList(),
    isLoadingInstalledApps: Boolean = false,
    onLoadInstalledApps: () -> Unit = {},
    onPickInstalledApp: (String) -> Unit = {},
    splits: List<com.apkpatcher.util.SplitChoice> = emptyList(),
    onToggleSplit: (String, Boolean) -> Unit = { _, _ -> }
) {
    var showInstalledPicker by rememberSaveable { mutableStateOf(false) }
    var showSplitPicker by rememberSaveable { mutableStateOf(false) }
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
            isHistoryView = isHistoryView,
            hasCurrent = hasCurrent,
            onOpenCurrent = onOpenCurrent
        )
        if (splits.isNotEmpty()) {
            Spacer(Modifier.height(12.dp))
            OutlinedButton(
                onClick = { showSplitPicker = true },
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                shape = RoundedCornerShape(28.dp)
            ) {
                Text(
                    "Choose splits (${splits.count { !it.excluded }} of ${splits.size} included)",
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.sp
                )
            }
        }
        Spacer(Modifier.height(22.dp))
        SectionLabel("What it does")
        Spacer(Modifier.height(10.dp))
        CapabilitiesCard()
        Spacer(Modifier.height(24.dp))
    }
    if (showSplitPicker) {
        SplitPickerDialog(
            splits = splits,
            onToggleSplit = onToggleSplit,
            onDismiss = { showSplitPicker = false }
        )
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
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(18.dp)) {
                Text(
                    title,
                    color = scheme.onSurface,
                    style = MaterialTheme.typography.titleLarge.copy(
                        fontSize = 20.sp, fontWeight = FontWeight.Bold
                    )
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
                    shape = RoundedCornerShape(28.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = scheme.primary,
                        contentColor = scheme.onPrimary
                    )
                ) {
                    Text(stringResource(R.string.choose_apk_or_bundle), fontWeight = FontWeight.Bold, fontSize = 14.sp)
                }
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = onOpenStart,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    shape = RoundedCornerShape(28.dp)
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
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, scheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(18.dp)) {
            Text(
                "Import from APK",
                color = scheme.onSurface,
                style = MaterialTheme.typography.titleLarge.copy(
                    fontSize = 20.sp, fontWeight = FontWeight.Bold
                )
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
                shape = RoundedCornerShape(28.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = scheme.primary,
                    contentColor = scheme.onPrimary
                )
            ) {
                Text(stringResource(R.string.choose_apk_or_bundle), fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
            }
            Spacer(Modifier.height(10.dp))
            OutlinedButton(
                onClick = onPickInstalled,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp),
                shape = RoundedCornerShape(28.dp)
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
        shape = RoundedCornerShape(24.dp),
        title = { Text("Pick installed app") },
        text = {
            Column(Modifier.fillMaxWidth().heightIn(max = 520.dp)) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("Search label or package…", fontSize = 12.sp) },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    trailingIcon = searchClearIcon(query) { query = "" }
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
                                        .clip(RoundedCornerShape(12.dp))
                                        .background(scheme.primary.copy(alpha = 0.12f)),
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
                                        fontFamily = JetBrainsMonoFontFamily,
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
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, scheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "Loaded app info",
                    color = scheme.onSurfaceVariant,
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
                            .clip(RoundedCornerShape(12.dp)),
                        contentScale = ContentScale.Crop
                    )
                } else {
                    Box(
                        modifier = Modifier
                            .size(56.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(scheme.surfaceVariant),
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
                            fontFamily = JetBrainsMonoFontFamily,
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
                        color = when {
                            isImporting || isScanning -> scheme.primary
                            hasScanned && patchableCount > 0 -> greenColor()
                            else -> scheme.onSurfaceVariant
                        },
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
                    if (!fileName.isNullOrBlank() && fileName != title) {
                        Spacer(Modifier.height(3.dp))
                        Text(
                            fileName,
                            color = scheme.onSurfaceVariant,
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 10.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
            Button(
                onClick = onOpenCurrent,
                enabled = canOpen,
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                shape = RoundedCornerShape(28.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = scheme.primary,
                    contentColor = scheme.onPrimary,
                    disabledContainerColor = scheme.surfaceVariant.copy(alpha = 0.35f),
                    disabledContentColor = scheme.onSurfaceVariant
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
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, scheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
            CapabilityRow("Gate tracing", "Finds premium, billing and VIP gates, with evidence", greenColor()) {
                SearchIcon(color = it, modifier = Modifier.size(22.dp))
            }
            CapabilityDivider()
            CapabilityRow("Many app types", "Android, React Native, Unity, Flutter, .NET and more. Full matrix in Settings.", tealColor()) {
                GearIcon(color = it, modifier = Modifier.size(22.dp))
            }
            CapabilityDivider()
            CapabilityRow("Step-by-step fixes", "Exact steps for findings that cannot be auto-patched", blueColor()) {
                ListIcon(color = it, modifier = Modifier.size(22.dp))
            }
            CapabilityDivider()
            CapabilityRow("Patch \u00b7 Rename \u00b7 Install", "Auto-patches gates, renames, changes package ID, signs and installs", purpleColor()) {
                WrenchIcon(color = it, modifier = Modifier.size(22.dp))
            }
        }
    }
}

@Composable
private fun CapabilityRow(
    title: String,
    subtitle: String,
    accent: Color,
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
                .clip(RoundedCornerShape(12.dp))
                .background(scheme.surfaceVariant),
            contentAlignment = Alignment.Center
        ) {
            icon(accent)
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
                fontWeight = FontWeight.Bold,
                fontSize = 12.sp,
                letterSpacing = 1.sp
            )
            Spacer(Modifier.height(6.dp))
            Text(
                statusText,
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
                        Text(stringResource(R.string.loading_app_info), fontWeight = FontWeight.Bold, fontSize = 13.sp)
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
                        Text(stringResource(R.string.choose_apk_or_bundle), fontWeight = FontWeight.Bold, fontSize = 14.sp)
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
                        Text(stringResource(R.string.stop_scan), fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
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
        QuickFilter.HIGH -> r.confidence >= HIGH_CONFIDENCE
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
    val showFindings = hasScanned || isScanning || isHistoryView

    // Index of the search/filter/findings header item in the LazyColumn:
    // 0 = scan action card, then the conditional notice items above it.
    val findingsHeaderIndex = 1 +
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
        if (hasScanned && results.isNotEmpty()) {
            item { RiskSummaryCard(riskSummary(results, tamperRisks)) }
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
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.5.sp
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    OutlinedButton(
                        onClick = onReset,
                        modifier = Modifier.heightIn(min = 50.dp),
                        shape = RoundedCornerShape(28.dp)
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
                    placeholder = { Text("Search class, method, type, evidence…", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp) },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    textStyle = MaterialTheme.typography.bodyMedium.copy(color = MaterialTheme.colorScheme.onSurface, fontSize = 12.5.sp),
                    trailingIcon = searchClearIcon(query) { query = "" },
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = MaterialTheme.colorScheme.primary,
                        unfocusedBorderColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.65f),
                        cursorColor = MaterialTheme.colorScheme.primary,
                        focusedContainerColor = Color.Transparent,
                        unfocusedContainerColor = Color.Transparent
                    )
                )
                Spacer(Modifier.width(8.dp))
                CircleIconButton(onClick = onCycleSort, contentDescription = "Sort findings") {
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
                        fontSize = 12.sp
                    )
                }
                TextButton(onClick = if (isScanning) onCancelScan else onReset) {
                    Text(
                        if (isScanning) "+ " + stringResource(R.string.stop_scan) else "+ " + stringResource(R.string.new_scan),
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
                            isScanning -> "${scanPhase.ifBlank { "Scanning" }} ${formatScanDuration(scanElapsedMs)}…"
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
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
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
                        "Spoof install source",
                        color = scheme.onSurface,
                        fontWeight = FontWeight.Bold,
                        fontSize = 15.5.sp
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Fake the install store (default: Google Play).",
                        color = scheme.onSurfaceVariant,
                        fontSize = 12.sp,
                        lineHeight = 17.sp
                    )
                }
                Spacer(Modifier.width(8.dp))
                CircleIconButton(onClick = { showDetails = !showDetails }, contentDescription = "Install source settings") {
                    GearIcon(color = accent, modifier = Modifier.size(20.dp))
                }
                Spacer(Modifier.width(8.dp))
                CircleIconButton(
                    onClick = { expanded = !expanded },
                    contentDescription = if (expanded) "Collapse install source card" else "Expand install source card"
                ) {
                    Text(if (expanded) "▾" else "▸", color = accent, fontSize = 14.sp)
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
                        fontWeight = FontWeight.SemiBold,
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
                    label = { Text("Custom store package", fontSize = 12.sp) },
                    placeholder = { Text("com.android.vending", fontSize = 12.5.sp) },
                    shape = RoundedCornerShape(14.dp),
                    textStyle = MaterialTheme.typography.bodyMedium.copy(color = scheme.onSurface, fontSize = 13.sp),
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
    onApplyPreset: (PatchPreset) -> Unit = {},
    onRequestPatch: (List<AnalysisResult>) -> Unit,
    onInstall: () -> Unit,
    onShareReport: () -> Unit,
    onExportReport: () -> Unit,
    onExportReportJson: () -> Unit = {},
    onShareApk: () -> Unit,
    onExportApk: () -> Unit,
    onCancelScan: () -> Unit,
    onReset: () -> Unit,
    onDismissError: () -> Unit,
    onOpenScan: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    var patchQuery by rememberSaveable { mutableStateOf("") }
    val patchableAll = results.filter { isAutoPatchable(it, profile) }
    val patchable = if (patchQuery.isBlank()) {
        patchableAll
    } else {
        val q = patchQuery.trim()
        patchableAll.filter { r ->
            r.location.contains(q, ignoreCase = true) ||
                r.method.contains(q, ignoreCase = true) ||
                typeLabel(r.type).contains(q, ignoreCase = true) ||
                r.description.contains(q, ignoreCase = true) ||
                r.evidence.any { it.contains(q, ignoreCase = true) }
        }
    }
    val installerFindings = patchableAll.filter { it.type == AnalysisResult.Type.INSTALL_SOURCE }
    val manual = results.size - patchableAll.size
    fun isSelected(r: AnalysisResult): Boolean =
        isFindingSelected(r, profile, selected, autoSelectAll, spoofInstallSource)
    val chosen = patchableAll.filter { isSelected(it) }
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
                    onExport = onExportReport,
                    onExportJson = onExportReportJson
                )
            }
        } else if (patchReport != null) {
            PatchReportCard(
                report = patchReport,
                onShare = onShareReport,
                onExport = onExportReport,
                onExportJson = onExportReportJson
            )
        } else {
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                border = BorderStroke(1.dp, scheme.outlineVariant),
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
                            "Tick findings above, then tap Patch app."
                        },
                        color = scheme.onSurfaceVariant,
                        fontSize = 12.sp,
                        lineHeight = 17.sp
                    )
                }
            }
        }
        }
        val serverCount = results.count { it.serverEnforced }
        if (serverCount > 0) {
            item { ServerGateCard(serverCount) }
        }
        item {
        Spacer(Modifier.height(18.dp))
        SectionLabel("Rename app")
        Spacer(Modifier.height(6.dp))
        Text(
            "Optional · change the name shown in the launcher.",
            color = scheme.onSurfaceVariant,
            fontSize = 12.sp,
            lineHeight = 17.sp
        )
        Spacer(Modifier.height(8.dp))
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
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
                    shape = RoundedCornerShape(14.dp),
                    textStyle = MaterialTheme.typography.bodyMedium.copy(color = scheme.onSurface, fontSize = 13.sp),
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
                        color = orangeColor(),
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
                            "Will rename to \"$trimmedRename\"."
                        } else {
                            "Same as the current name."
                        },
                        color = if (renameActive) tealColor() else scheme.onSurfaceVariant,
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
            "Optional · installs alongside the original under a new ID, with fresh app data. Some features may break.",
            color = scheme.onSurfaceVariant,
            fontSize = 11.5.sp,
            lineHeight = 16.sp
        )
        Spacer(Modifier.height(8.dp))
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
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
                            maxLines = 2,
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
                    shape = RoundedCornerShape(14.dp),
                    textStyle = MaterialTheme.typography.bodyMedium.copy(color = scheme.onSurface, fontSize = 13.sp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = scheme.primary,
                        unfocusedBorderColor = scheme.outline.copy(alpha = 0.65f),
                        disabledBorderColor = scheme.outline.copy(alpha = 0.35f),
                        errorBorderColor = redColor(),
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
                        color = orangeColor(),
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
                    Text(packageError, color = redColor(), fontSize = 11.sp)
                } else if (trimmedPackage.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        if (packageActive) {
                            "Will change the package to $trimmedPackage. Install may fail if splits depend on the old ID."
                        } else {
                            "Same as the current package ID."
                        },
                        color = if (packageActive) orangeColor() else scheme.onSurfaceVariant,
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
            "Uninstall the original app before installing the patched build.",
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
                border = BorderStroke(1.dp, scheme.outlineVariant),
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
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                        shape = RoundedCornerShape(28.dp),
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
                border = BorderStroke(1.dp, scheme.outlineVariant),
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
                    if (patchQuery.isBlank()) "${patchableAll.size} patchable finding(s)" else "${patchable.size} of ${patchableAll.size} patchable finding(s)",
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
            Spacer(Modifier.height(10.dp))
            Text(
                "Presets · tap to select a whole bundle, then patch",
                color = scheme.onSurfaceVariant,
                fontSize = 11.5.sp
            )
            Spacer(Modifier.height(6.dp))
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                verticalAlignment = Alignment.CenterVertically
            ) {
                PatchPreset.entries.forEachIndexed { index, preset ->
                    if (index > 0) Spacer(Modifier.width(6.dp))
                    val presetActive = presetSelection(preset, patchableAll) { true }.let { sigs ->
                        sigs.isNotEmpty() &&
                            patchableAll
                                .filter { it.type != AnalysisResult.Type.INSTALL_SOURCE }
                                .all { isSelected(it) == (it.methodSignature in sigs) }
                    }
                    FilterChipBox(
                        label = preset.label,
                        color = presetColor(preset),
                        active = presetActive
                    ) { if (canEdit) onApplyPreset(preset) }
                }
            }
            Spacer(Modifier.height(10.dp))
            OutlinedTextField(
                value = patchQuery,
                onValueChange = { patchQuery = it },
                modifier = Modifier.fillMaxWidth(),
                placeholder = {
                    Text("Filter patch findings…", color = scheme.onSurfaceVariant, fontSize = 12.sp)
                },
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
                textStyle = MaterialTheme.typography.bodyMedium.copy(color = scheme.onSurface, fontSize = 12.5.sp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = scheme.primary,
                    unfocusedBorderColor = scheme.outline.copy(alpha = 0.65f),
                    cursorColor = scheme.primary,
                    focusedContainerColor = Color.Transparent,
                    unfocusedContainerColor = Color.Transparent
                )
            )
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
                        shape = RoundedCornerShape(24.dp),
                        border = BorderStroke(
                            1.dp,
                            if (checked) color.copy(alpha = 0.55f) else scheme.outline.copy(alpha = 0.40f)
                        ),
                        colors = CardDefaults.outlinedCardColors(
                            containerColor = scheme.surface
                        )
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = null,
                                enabled = canEdit,
                                colors = CheckboxDefaults.colors(
                                    checkedColor = color,
                                    checkmarkColor = contrastingContentColor(color),
                                    uncheckedColor = scheme.onSurfaceVariant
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
                                    color = if (planned != null && !planned.applicable) orangeColor() else scheme.onSurfaceVariant,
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
                shape = RoundedCornerShape(24.dp),
                border = BorderStroke(1.dp, scheme.outlineVariant),
                colors = CardDefaults.outlinedCardColors(containerColor = orangeColor().copy(alpha = 0.10f))
            ) {
                Text(
                    "HISTORY VIEW · The APK is not loaded. Reload or rescan it from Scan before patching.",
                    color = orangeColor(),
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
                shape = RoundedCornerShape(24.dp),
                border = BorderStroke(1.dp, scheme.outlineVariant),
                colors = CardDefaults.outlinedCardColors(containerColor = orangeColor().copy(alpha = 0.08f))
            ) {
                Text(
                    "${profile.label}: dex auto-patching does not apply to this app. Engine-patchable findings (such as managed .NET gate methods) and app rename can still be applied; other findings need the manual steps from the Scan tab.",
                    color = orangeColor(),
                    fontSize = 11.5.sp,
                    modifier = Modifier.fillMaxWidth().padding(12.dp)
                )
            }
            }
        }

        if (errorMessage != null) {
            item { ErrorCard(errorMessage, onDismissError) }
        }
        // Reserve room for the sticky footer below (button + links row).
        item { Spacer(Modifier.height(144.dp)) }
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
        Button(
            onClick = { onRequestPatch(chosen) },
            enabled = canPatchNow,
            modifier = Modifier.fillMaxWidth().height(52.dp),
            shape = RoundedCornerShape(28.dp),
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
                    stringResource(if (isScanning) R.string.stop_scan else R.string.new_scan),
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
    val clipboard = LocalClipboard.current
    val clipboardScope = rememberCoroutineScope()
    val context = LocalContext.current

    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, color.copy(alpha = 0.55f)),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                TypeBadge(r.type, color)
                if (r.thirdParty) {
                    Spacer(Modifier.width(6.dp))
                    Box(
                        Modifier
                            .clip(RoundedCornerShape(12.dp))
                            .background(orangeColor().copy(alpha = 0.18f))
                            .padding(horizontal = 6.dp, vertical = 2.dp)
                    ) {
                        Text(
                            "THIRD-PARTY · MANUAL",
                            color = orangeColor(),
                            fontWeight = FontWeight.Bold,
                            fontSize = 10.5.sp,
                            letterSpacing = 0.4.sp
                        )
                    }
                }
                if (r.serverEnforced) {
                    Spacer(Modifier.width(6.dp))
                    Box(
                        Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .background(blueColor().copy(alpha = 0.18f))
                            .padding(horizontal = 6.dp, vertical = 2.dp)
                    ) {
                        Text(
                            "SERVER CHECK",
                            color = blueColor(),
                            fontWeight = FontWeight.Bold,
                            fontSize = 10.5.sp,
                            letterSpacing = 0.4.sp
                        )
                    }
                }
                Spacer(Modifier.weight(1f))
                Box(
                    Modifier
                        .clip(RoundedCornerShape(50.dp))
                        .background(color.copy(alpha = 0.14f))
                        .padding(horizontal = 8.dp, vertical = 3.dp)
                ) {
                    Text(
                        "${confidenceLabel(r.confidence)} · ${r.confidence}%",
                        color = color,
                        fontWeight = FontWeight.Bold,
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
                modifier = Modifier.animateContentSize(),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 12.5.sp,
                lineHeight = 17.sp,
                maxLines = if (expanded) Int.MAX_VALUE else 3,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(4.dp))
            Text(
                "Why: ${findingWhy(r)}",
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
            Row(
                modifier = Modifier.fillMaxWidth()
                    .semantics {
                        role = Role.Button
                        stateDescription = if (expanded) "Expanded" else "Collapsed"
                    }
                    .clickable { expanded = !expanded },
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    when {
                        expanded -> "Hide patch steps"
                        autoPatchable -> "How to patch"
                        else -> "Manual patch steps"
                    },
                    color = color,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.5.sp
                )
                Spacer(Modifier.weight(1f))
                Text(if (expanded) "▲" else "▼", color = color, fontSize = 11.sp)
            }

            if (expanded) {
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
                                fontWeight = FontWeight.Bold,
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
                                    fontFamily = JetBrainsMonoFontFamily,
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
                                    fontFamily = JetBrainsMonoFontFamily,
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
                            "Score",
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontWeight = FontWeight.Bold,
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
                                    if (commands.isEmpty()) "Copied step" else "Copied command",
                                    Toast.LENGTH_SHORT
                                ).show()
                            }) {
                                Text(
                                    "Copy",
                                    color = color,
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
                            ClipData.newPlainText("ApkPatcher finding", copyText(r)).toClipEntry()
                        )
                    }
                    Toast.makeText(context, "Copied steps", Toast.LENGTH_SHORT).show()
                }) {
                    Text(
                        "Copy steps",
                        color = color,
                        fontWeight = FontWeight.Bold,
                        fontSize = 11.5.sp
                    )
                }

                TextButton(onClick = {
                    clipboardScope.launch {
                        clipboard.setClipEntry(
                            ClipData.newPlainText(
                                "Frida hook",
                                FridaHookGenerator.generate(r)
                            ).toClipEntry()
                        )
                    }
                    Toast.makeText(context, "Copied Frida hook", Toast.LENGTH_SHORT).show()
                }) {
                    Text(
                        "Copy Frida hook",
                        color = color,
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
                        shape = RoundedCornerShape(14.dp)
                    )
                    Spacer(Modifier.height(6.dp))
                    OutlinedTextField(
                        value = rvaBytesText,
                        onValueChange = { rvaBytesText = it },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        label = { Text("Patch bytes (hex)", fontSize = 12.sp) },
                        placeholder = { Text("31 C0 C3", fontSize = 12.5.sp) },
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
                                rvaError = "Enter a hex RVA and non-empty even-length hex bytes."
                            } else {
                                rvaError = null
                                onCustomRvaPatch(r, rvaText.trim(), rvaBytesText.trim())
                            }
                        },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                        shape = RoundedCornerShape(28.dp)
                    ) {
                        Text("Apply RVA patch", fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                    }
                }
            }
        }
    }
}
