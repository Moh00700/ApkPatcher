package com.apkpatcher.ui
import com.apkpatcher.ui.theme.SpaceGroteskFontFamily
import com.apkpatcher.ui.theme.paletteBackgroundBrush

import androidx.compose.ui.res.stringResource

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.displayCutoutPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import androidx.compose.ui.text.style.TextAlign
import java.util.Locale
import com.apkpatcher.InstalledAppItem
import com.apkpatcher.R
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.AppInfo
import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.analyzer.PairIpNativePatcher
import com.apkpatcher.analyzer.TamperRisk
import com.apkpatcher.data.local.ScanRecord
import com.apkpatcher.patcher.ApkPatcher
import com.apkpatcher.ui.QuickFilter
import com.apkpatcher.ui.SortMode

internal fun isFindingSelected(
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
    isDryRunning: Boolean = false,
    dryRunResult: ApkPatcher.DryRunResult? = null,
    errorMessage: String?,
    results: List<AnalysisResult>,
    profile: AppProfile? = null,
    plan: Map<String, ApkPatcher.PlannedPatch> = emptyMap(),
    appInfo: AppInfo? = null,
    tamperRisks: List<TamperRisk> = emptyList(),
    history: List<ScanRecord> = emptyList(),
    autoSelectAll: Boolean = true,
    spoofInstallSource: Boolean = false,
    spoofSignature: Boolean = false,
    debuggableBackup: Boolean = false,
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
    smoothMotion: Boolean = false,
    ambientTouchMode: AmbientTouchMode = AmbientTouchMode.GRAB,
    batteryLevelPercent: Int = 100,
    batteryCharging: Boolean = false,
    powerSaveMode: Boolean = false,
    patchCelebrationSignal: Int = 0,
    onboardingSeen: Boolean = false,
    hapticsEnabled: Boolean = true,
    selectedFindings: MutableMap<String, Boolean>,
    isHistoryView: Boolean = false,
    canReloadHistory: Boolean = false,
    themeMode: ThemeMode = ThemeMode.CLASSIC,
    themeStyle: ThemeStyle = ThemeStyle.DARK,
    dynamicColor: Boolean = false,
    textSizePercent: Int = 100,
    onTextSizePercentChange: (Int) -> Unit = {},
    onThemeModeChange: (ThemeMode) -> Unit = {},
    onThemeStyleChange: (ThemeStyle) -> Unit = {},
    onDynamicColorChange: (Boolean) -> Unit = {},
    onPickApk: () -> Unit,
    onScan: () -> Unit = {},
    onCancelScan: () -> Unit,
    onRenameLabelChange: (String) -> Unit = {},
    onPackageIdChange: (String) -> Unit = {},
    onAutoPatch: (List<AnalysisResult>, String?, String?, String) -> Unit,
    onDryRun: (List<AnalysisResult>, String?, String?, String) -> Unit = { _, _, _, _ -> },
    pairIpStripWarning: String? = null,
    onConfirmPairIpStrip: () -> Unit = {},
    onDismissPairIpStrip: () -> Unit = {},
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
    onSpoofSignatureChange: (Boolean) -> Unit = {},
    onDebuggableBackupChange: (Boolean) -> Unit = {},
    onPickMergeBundle: () -> Unit = {},
    onInstallerTargetChange: (String) -> Unit = {},
    onSaveHistoryChange: (Boolean) -> Unit = {},
    onLearnPerPackageChange: (Boolean) -> Unit = {},
    onClearPackageMemory: () -> Unit = {},
    onBatteryAwareParticlesChange: (Boolean) -> Unit = {},
    onSmoothMotionChange: (Boolean) -> Unit = {},
    onAmbientTouchModeChange: (AmbientTouchMode) -> Unit = {},
    onOnboardingSeenChange: (Boolean) -> Unit = {},
    onRestoreOriginal: () -> Unit = {},
    onHapticsChange: (Boolean) -> Unit = {},
    onExportDiagnostics: (Boolean) -> Unit = {},
    onExportKeystore: (String) -> Unit = {},
    onGeneratePortableKey: (String) -> Unit = {},
    onResetSettings: () -> Unit = {},
    splits: List<com.apkpatcher.util.SplitChoice> = emptyList(),
    onToggleSplit: (String, Boolean) -> Unit = { _, _ -> },
    scanDiff: HistoryDiff? = null,
    scanDiffTitle: String? = null,
    onCompareHistory: (ScanRecord) -> Unit = {},
    onDismissScanDiff: () -> Unit = {},
    batchItems: List<BatchItem> = emptyList(),
    batchRunning: Boolean = false,
    onPickBatchFiles: () -> Unit = {},
    onRunBatch: () -> Unit = {},
    onCancelBatch: () -> Unit = {},
    onRemoveBatchItem: (String) -> Unit = {},
    onClearBatch: () -> Unit = {},
    updateWatchAlerts: List<UpdateAlert> = emptyList(),
    availableUpdate: AvailableUpdate? = null,
    checkUpdatesOnLaunch: Boolean = false,
    updateCheckStatus: String? = null,
    onCheckUpdatesOnLaunchChange: (Boolean) -> Unit = {},
    onCheckUpdates: () -> Unit = {},
    userPresets: List<UserPreset> = emptyList(),
    onSaveUserPreset: (String, Set<AnalysisResult.Type>, Boolean) -> Unit = { _, _, _ -> },
    onDeleteUserPreset: (String) -> Unit = {},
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
    // Distinct haptics for the two moments the vocabulary promises:
    // a reject buzz on any failure surfacing, a confirm pulse when the
    // patch-complete celebration fires.
    LaunchedEffect(errorMessage) {
        if (errorMessage != null) appHaptics(AppHaptic.ERROR)
    }
    LaunchedEffect(patchCelebrationSignal) {
        if (patchCelebrationSignal > 0) appHaptics(AppHaptic.CONFIRM)
    }
    val ambientInteraction = rememberAmbientInteractionState()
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

    // Dry run never writes output or re-signs, so it skips the summary
    // dialog and runs straight away; the result card stays visible until
    // the next scan/reset.
    val requestDryRun: (List<AnalysisResult>) -> Unit = { chosen ->
        val currentLabel = appInfo?.label?.takeIf { it.isNotBlank() } ?: targetName
        val newName = renameLabel.trim().takeIf { it.isNotEmpty() && it != currentLabel }
        val newPkg = packageId.trim().takeIf { it.isNotEmpty() && it != appInfo?.packageName }
        if (chosen.isNotEmpty() || newName != null || newPkg != null) {
            onDryRun(chosen, newName, newPkg, installerTarget)
        }
    }

    // One-tap "Quick Patch (Recommended)" from the scan results: patch
    // the current selection when it is runnable, otherwise fall back to
    // the recommended auto-patchable findings (selecting them first so
    // the Patch tab reflects what is about to run). Still goes through
    // requestPatch's summary confirmation.
    val quickPatch: () -> Unit = {
        val targets = quickPatchFindings(results, profile) { isChosen(it) }
        targets.filterNot { isChosen(it) }.forEach { selected[it.methodSignature] = true }
        if (targets.isNotEmpty()) {
            appHaptics(AppHaptic.CONFIRM)
            requestPatch(targets)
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

    val applyUserPreset: (UserPreset) -> Unit = { preset ->
        val sigs = userPresetSelection(preset, results, { isAutoPatchable(it, profile) }) {
            isRecommendedGate(it)
        }
        results.forEach { r ->
            if (isAutoPatchable(r, profile) && r.type != AnalysisResult.Type.INSTALL_SOURCE) {
                selected[r.methodSignature] = r.methodSignature in sigs
            }
        }
        appHaptics(AppHaptic.CONFIRM)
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
    // Measured phone-nav height (reported by BottomNav via
    // onHeightChanged, scrim + pill + navigation-bar inset included)
    // plus breathing room. No fixed guess: 0 until the first measure,
    // then exactly what the bar occupies.
    var navHeightDp by remember { mutableIntStateOf(0) }
    val bottomReserveDp = if (!isExpanded && navHeightDp > 0) navHeightDp + 6 else 0
    val styleDark = when (themeStyle) {
        ThemeStyle.DARK -> true
        ThemeStyle.LIGHT -> false
        ThemeStyle.SYSTEM -> isSystemInDarkTheme()
    }

    // No Scaffold bottomBar: the phone navbar is overlaid inside the content
    // Box below so its transparent pill truly shows the page/particles
    // behind it (the Scaffold slot paints its own background).
    Scaffold(
        // Transparent: the content Box paints the palette background
        // (solid, or the il2patch diagonal gradient for two-colour themes).
        // Zero window insets: the frosted BottomNav applies the real
        // navigationBarsPadding() itself and reports its measured height
        // for the content reserve, so the bottom inset is counted exactly
        // once; the content Row re-adds only the status-bar inset below.
        contentWindowInsets = WindowInsets(left = 0.dp, top = 0.dp, right = 0.dp, bottom = 0.dp),
        containerColor = Color.Transparent
    ) { padding ->
        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .statusBarsPadding()
                .displayCutoutPadding()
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
                    .background(
                        if (dynamicColor) {
                            SolidColor(MaterialTheme.colorScheme.background)
                        } else {
                            paletteBackgroundBrush(themeMode, styleDark)
                        }
                    )
                    .ambientTouchInput(ambientInteraction)
            ) {
            AmbientBackground(
                Modifier.fillMaxSize(),
                enabled = confettiEnabled,
                effect = backgroundEffect,
                sizeScale = particleSizeScale,
                glowScale = particleGlowScale,
                batteryPolicy = batteryPolicy,
                interaction = ambientInteraction,
                touchMode = ambientTouchMode,
                smoothMotion = smoothMotion,
                batteryLevelPercent = batteryLevelPercent,
                batteryCharging = batteryCharging,
                celebrationSignal = patchCelebrationSignal,
                batteryAware = batteryAwareParticles
            )
            Column(
                modifier = Modifier
                    .align(Alignment.TopCenter)
                    .widthIn(max = 640.dp)
                    .fillMaxHeight()
                    .background(Color.Transparent)
                    // Reserve exactly the measured BottomNav height
                    // (scrim + pill + navigation-bar inset, reported via
                    // onHeightChanged) so scrolling content stops above
                    // the frosted pill instead of hiding behind it.
                    .padding(bottom = bottomReserveDp.dp)
            ) {
                if (currentTab == BottomTab.START && !showSettings) {
                    BrandingHeader()
                } else {
                    CompactHeader(
                        when {
                            showSettings -> stringResource(R.string.header_settings)
                            currentTab == BottomTab.SCAN -> stringResource(R.string.header_scan)
                            currentTab == BottomTab.PATCH -> stringResource(R.string.header_patch)
                            currentTab == BottomTab.HISTORY -> stringResource(R.string.header_history)
                            else -> stringResource(R.string.header_start)
                        }
                    )
                }
                val tabMotionEnabled = rememberMotionEnabled()
                val tabFadeSpec = rememberAppSpringSnappy<Float>()
                val tabSlideSpec = rememberAppSpringSnappy<Int>()
                // Per-tab saveable-state scopes: without this, switching
                // tabs disposes the outgoing tab's composition and loses
                // its scroll position, search query, filters and expanded
                // cards (rememberSaveable values are keyed to the holder
                // entry for the tab, restored on return).
                val tabStateHolder = rememberSaveableStateHolder()
                AnimatedContent(
                    targetState = if (showSettings) BottomTab.SETTINGS else currentTab,
                    transitionSpec = {
                        val forward = targetState.ordinal >= initialState.ordinal
                        if (tabMotionEnabled) {
                            (fadeIn(animationSpec = tabFadeSpec) +
                                slideInHorizontally(animationSpec = tabSlideSpec) { offset -> if (forward) offset / 8 else -offset / 8 }) togetherWith
                                (fadeOut(animationSpec = tabFadeSpec) +
                                    slideOutHorizontally(animationSpec = tabSlideSpec) { offset -> if (forward) -offset / 8 else offset / 8 })
                        } else {
                            fadeIn() togetherWith fadeOut()
                        }
                    },
                    label = "tabContent"
                ) { tab ->
                tabStateHolder.SaveableStateProvider(tab.name) {
                // Branch on the AnimatedContent target, not the outer state:
                // otherwise both outgoing and incoming sides render the new
                // screen and the transition has nothing to animate.
                when {
                    tab == BottomTab.SETTINGS -> SettingsContent(
                        autoSelectAll = autoSelectAll,
                        saveHistory = saveHistory,
                        learnPerPackage = learnPerPackage,
                        learnedPackageCount = learnedPackageCount,
                        batteryAwareParticles = batteryAwareParticles,
                        smoothMotion = smoothMotion,
                        ambientTouchMode = ambientTouchMode,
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
                        textSizePercent = textSizePercent,
                        onTextSizePercentChange = onTextSizePercentChange,
                        onThemeModeChange = onThemeModeChange,
                        onThemeStyleChange = onThemeStyleChange,
                        onDynamicColorChange = onDynamicColorChange,
                        onAutoSelectAllChange = onAutoSelectAllChange,
                        onSaveHistoryChange = onSaveHistoryChange,
                        onLearnPerPackageChange = onLearnPerPackageChange,
                        onClearPackageMemory = onClearPackageMemory,
                        onBatteryAwareParticlesChange = onBatteryAwareParticlesChange,
                        onSmoothMotionChange = onSmoothMotionChange,
                        onAmbientTouchModeChange = onAmbientTouchModeChange,
                        onHapticsChange = onHapticsChange,
                        onExportDiagnostics = onExportDiagnostics,
                        onResetSettings = onResetSettings,
                        checkUpdatesOnLaunch = checkUpdatesOnLaunch,
                        updateCheckStatus = updateCheckStatus,
                        availableUpdateVersion = availableUpdate?.version,
                        onCheckUpdatesOnLaunchChange = onCheckUpdatesOnLaunchChange,
                        onCheckUpdates = onCheckUpdates,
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
                        onClearKeystore = onClearKeystore,
                        onExportKeystore = onExportKeystore,
                        onGeneratePortableKey = onGeneratePortableKey
                    )
                    tab == BottomTab.START -> StartContent(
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
                        onPickMergeBundle = onPickMergeBundle,
                        onDismissError = onDismissError,
                        onOpenCurrent = { currentTab = BottomTab.SCAN },
                        showOnboarding = !onboardingSeen,
                        onDismissOnboarding = { onOnboardingSeenChange(true) },
                        installedApps = installedApps,
                        isLoadingInstalledApps = isLoadingInstalledApps,
                        onLoadInstalledApps = onLoadInstalledApps,
                        onPickInstalledApp = onPickInstalledApp,
                        splits = splits,
                        onToggleSplit = onToggleSplit,
                        batchItems = batchItems,
                        batchRunning = batchRunning,
                        onPickBatchFiles = onPickBatchFiles,
                        onRunBatch = onRunBatch,
                        onCancelBatch = onCancelBatch,
                        onRemoveBatchItem = onRemoveBatchItem,
                        onClearBatch = onClearBatch,
                        updateWatchAlerts = updateWatchAlerts,
                        availableUpdate = availableUpdate,
                        appVersion = appVersion
                    )
                    tab == BottomTab.PATCH -> if (noScan) {
                        NoScanContent(
                            title = stringResource(R.string.empty_nothing_patch_title),
                            message = stringResource(R.string.empty_nothing_patch_body),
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
                            spoofSignature = spoofSignature,
                            debuggableBackup = debuggableBackup,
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
                            isDryRunning = isDryRunning,
                            dryRunResult = dryRunResult,
                            errorMessage = errorMessage,
                            isHistoryView = isHistoryView,
                            onRenameLabelChange = onRenameLabelChange,
                            onPackageIdChange = onPackageIdChange,
                            onSpoofInstallSourceChange = onSpoofInstallSourceChange,
                            onSpoofSignatureChange = onSpoofSignatureChange,
                            onDebuggableBackupChange = onDebuggableBackupChange,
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
                            userPresets = userPresets,
                            onSaveUserPreset = onSaveUserPreset,
                            onDeleteUserPreset = onDeleteUserPreset,
                            onApplyUserPreset = applyUserPreset,
                            onRequestPatch = requestPatch,
                            onRequestDryRun = requestDryRun,
                            onInstall = onInstall,
                            onShareReport = onShareReport,
                            onRestoreOriginal = onRestoreOriginal,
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
                    tab == BottomTab.HISTORY -> HistoryContent(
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
                        onClear = onClearHistory,
                        onCompareRecord = onCompareHistory,
                        onImportApk = onPickApk
                    )
                    tab == BottomTab.SCAN && noScan -> NoScanContent(
                        title = stringResource(R.string.empty_no_app_title),
                        message = stringResource(R.string.empty_no_app_body),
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
                        onQuickPatch = quickPatch,
                        onCustomRvaPatch = applyCustomRva,
                        onReset = resetToStart,
                        onDismissError = onDismissError
                    )
                }
                } // SaveableStateProvider
                } // AnimatedContent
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
                        patchCount = results.count { isChosen(it) },
                        onHeightChanged = { navHeightDp = it }
                    )
                }
            }
            }
        }
    }

    scanDiff?.let { diff ->
        ScanDiffDialog(
            title = scanDiffTitle ?: "",
            diff = diff,
            onDismiss = onDismissScanDiff
        )
    }

    pairIpStripWarning?.let { warning ->
        PairIpStripDialog(
            warning = warning,
            onConfirm = onConfirmPairIpStrip,
            onDismiss = onDismissPairIpStrip
        )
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
private fun BrandingHeader() {
    val scheme = MaterialTheme.colorScheme
    // il2patch header: centred logo + title, gradient on the first word,
    // tagline underneath.
    val gradient = Brush.linearGradient(
        listOf(
            lerp(scheme.primary, Color.White, 0.35f),
            scheme.primary,
            lerp(scheme.background, scheme.primary, 0.8f)
        )
    )
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 20.dp, end = 20.dp, top = 16.dp, bottom = 8.dp),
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
            Text(
                text = buildAnnotatedString {
                    withStyle(SpanStyle(brush = gradient)) {
                        append(stringResource(R.string.brand_apk))
                    }
                },
                fontFamily = SpaceGroteskFontFamily,
                fontWeight = FontWeight.Bold,
                fontSize = 34.sp,
                letterSpacing = (-0.02).em
            )
            Text(
                stringResource(R.string.brand_patcher),
                color = scheme.onSurface,
                fontFamily = SpaceGroteskFontFamily,
                fontWeight = FontWeight.Bold,
                fontSize = 34.sp,
                letterSpacing = (-0.02).em
            )
        }
        Text(
            stringResource(R.string.brand_tagline),
            color = scheme.onSurfaceVariant,
            fontSize = 15.sp,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = 8.dp)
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
            Text(
                text = buildAnnotatedString {
                    withStyle(
                        SpanStyle(
                            brush = Brush.linearGradient(
                                listOf(
                                    lerp(scheme.primary, Color.White, 0.35f),
                                    scheme.primary,
                                    lerp(scheme.background, scheme.primary, 0.8f)
                                )
                            )
                        )
                    ) {
                        append(stringResource(R.string.brand_apk))
                    }
                },
                fontFamily = SpaceGroteskFontFamily,
                fontWeight = FontWeight.Bold,
                fontSize = 20.sp,
                letterSpacing = (-0.01).em
            )
            Text(
                stringResource(R.string.brand_patcher),
                color = scheme.onSurface,
                fontFamily = SpaceGroteskFontFamily,
                fontWeight = FontWeight.Bold,
                fontSize = 20.sp,
                letterSpacing = (-0.01).em
            )
        }
        Spacer(Modifier.weight(1f))
        Text(title, color = scheme.onSurfaceVariant, fontWeight = FontWeight.Medium, fontSize = 13.sp)
    }
}

@Composable
fun SectionLabel(text: String) {
    Text(
        text.uppercase(Locale.getDefault()),
        modifier = Modifier.semantics { heading() },
        color = MaterialTheme.colorScheme.primary,
        style = MaterialTheme.typography.titleSmall.copy(fontSize = 13.sp, letterSpacing = 0.12.em)
    )
}

@Composable
internal fun CircleIconButton(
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
