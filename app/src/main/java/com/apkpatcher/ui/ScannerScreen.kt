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
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import androidx.compose.ui.text.style.TextAlign
import java.util.Locale
import com.apkpatcher.R
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.analyzer.PairIpNativePatcher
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
    scan: ScanUiState,
    patch: PatchUiState,
    settings: SettingsUiState,
    historyState: HistoryUiState,
    actions: ScannerActions,
    selectedFindings: MutableMap<String, Boolean>
) {
    // Grouped-state aliases: the body below uses the original flat names.
    val targetName = scan.targetName
    val isImporting = scan.isImporting
    val isScanning = scan.isScanning
    val hasScanned = scan.hasScanned
    val errorMessage = scan.errorMessage
    val results = scan.results
    val profile = scan.profile
    val plan = scan.plan
    val appInfo = scan.appInfo
    val inspectionApkFile = scan.inspectionApkFile
    val tamperRisks = scan.tamperRisks
    val scanKey = scan.scanKey
    val scanElapsedMs = scan.scanElapsedMs
    val scanPhase = scan.scanPhase
    val scanProgress = scan.scanProgress
    val installedApps = scan.installedApps
    val isLoadingInstalledApps = scan.isLoadingInstalledApps
    val splits = scan.splits
    val includeThirdParty = scan.includeThirdParty
    val isHistoryView = scan.isHistoryView
    val canReloadHistory = scan.canReloadHistory
    val updateWatchAlerts = scan.updateWatchAlerts
    val availableUpdate = scan.availableUpdate
    val renameLabel = patch.renameLabel
    val packageId = patch.packageId
    val isPatching = patch.isPatching
    val patchStatus = patch.patchStatus
    val patchedApkPath = patch.patchedApkPath
    val patchReport = patch.patchReport
    val isDryRunning = patch.isDryRunning
    val dryRunResult = patch.dryRunResult
    val installerTarget = patch.installerTarget
    val spoofInstallSource = patch.spoofInstallSource
    val spoofSignature = patch.spoofSignature
    val debuggableBackup = patch.debuggableBackup
    val securityHardening = patch.securityHardening
    val pairIpStripWarning = patch.pairIpStripWarning
    val batchItems = patch.batchItems
    val batchRunning = patch.batchRunning
    val userPresets = patch.userPresets
    val autoSelectAll = settings.autoSelectAll
    val saveHistory = settings.saveHistory
    val learnPerPackage = settings.learnPerPackage
    val learnedPackageCount = settings.learnedPackageCount
    val confettiEnabled = settings.confettiEnabled
    val backgroundEffect = settings.backgroundEffect
    val particleSizeScale = settings.particleSizeScale
    val particleGlowScale = settings.particleGlowScale
    val appVersion = settings.appVersion
    val batteryAwareParticles = settings.batteryAwareParticles
    val smoothMotion = settings.smoothMotion
    val ambientTouchMode = settings.ambientTouchMode
    val batteryLevelPercent = settings.batteryLevelPercent
    val batteryCharging = settings.batteryCharging
    val powerSaveMode = settings.powerSaveMode
    val patchCelebrationSignal = settings.patchCelebrationSignal
    val onboardingSeen = settings.onboardingSeen
    val hapticsEnabled = settings.hapticsEnabled
    val themeMode = settings.themeMode
    val themeStyle = settings.themeStyle
    val dynamicColor = settings.dynamicColor
    val textSizePercent = settings.textSizePercent
    val cacheSizeBytes = settings.cacheSizeBytes
    val checkUpdatesOnLaunch = settings.checkUpdatesOnLaunch
    val updateCheckStatus = settings.updateCheckStatus
    val keystoreFileName = settings.keystoreFileName
    val keystoreActive = settings.keystoreActive
    val keystoreFingerprint = settings.keystoreFingerprint
    val history = historyState.history
    val scanDiff = historyState.scanDiff
    val scanDiffTitle = historyState.scanDiffTitle
    val historyTotalCount = historyState.historyTotalCount
    val historyPagingSourceFactory = historyState.historyPagingSourceFactory
    val onTextSizePercentChange = actions.onTextSizePercentChange
    val onThemeModeChange = actions.onThemeModeChange
    val onThemeStyleChange = actions.onThemeStyleChange
    val onDynamicColorChange = actions.onDynamicColorChange
    val onPickApk = actions.onPickApk
    val onScan = actions.onScan
    val onCancelScan = actions.onCancelScan
    val onRenameLabelChange = actions.onRenameLabelChange
    val onPackageIdChange = actions.onPackageIdChange
    val onAutoPatch = actions.onAutoPatch
    val onDryRun = actions.onDryRun
    val onConfirmPairIpStrip = actions.onConfirmPairIpStrip
    val onDismissPairIpStrip = actions.onDismissPairIpStrip
    val onInstall = actions.onInstall
    val onShareReport = actions.onShareReport
    val onExportReport = actions.onExportReport
    val onExportReportJson = actions.onExportReportJson
    val onShareApk = actions.onShareApk
    val onExportApk = actions.onExportApk
    val onReset = actions.onReset
    val onDismissError = actions.onDismissError
    val onOpenHistoryRecord = actions.onOpenHistoryRecord
    val onRescanHistoryRecord = actions.onRescanHistoryRecord
    val onReloadHistory = actions.onReloadHistory
    val onDeleteHistory = actions.onDeleteHistory
    val onClearHistory = actions.onClearHistory
    val onAutoSelectAllChange = actions.onAutoSelectAllChange
    val onSpoofInstallSourceChange = actions.onSpoofInstallSourceChange
    val onSpoofSignatureChange = actions.onSpoofSignatureChange
    val onDebuggableBackupChange = actions.onDebuggableBackupChange
    val onSecurityHardeningChange = actions.onSecurityHardeningChange
    val onPickMergeBundle = actions.onPickMergeBundle
    val onInstallerTargetChange = actions.onInstallerTargetChange
    val onSaveHistoryChange = actions.onSaveHistoryChange
    val onLearnPerPackageChange = actions.onLearnPerPackageChange
    val onClearPackageMemory = actions.onClearPackageMemory
    val onBatteryAwareParticlesChange = actions.onBatteryAwareParticlesChange
    val onSmoothMotionChange = actions.onSmoothMotionChange
    val onAmbientTouchModeChange = actions.onAmbientTouchModeChange
    val onOnboardingSeenChange = actions.onOnboardingSeenChange
    val onRestoreOriginal = actions.onRestoreOriginal
    val onHapticsChange = actions.onHapticsChange
    val onExportDiagnostics = actions.onExportDiagnostics
    val onExportKeystore = actions.onExportKeystore
    val onGeneratePortableKey = actions.onGeneratePortableKey
    val onResetSettings = actions.onResetSettings
    val onToggleSplit = actions.onToggleSplit
    val onCompareHistory = actions.onCompareHistory
    val onDismissScanDiff = actions.onDismissScanDiff
    val onPickBatchFiles = actions.onPickBatchFiles
    val onRunBatch = actions.onRunBatch
    val onCancelBatch = actions.onCancelBatch
    val onRemoveBatchItem = actions.onRemoveBatchItem
    val onClearBatch = actions.onClearBatch
    val onCheckUpdatesOnLaunchChange = actions.onCheckUpdatesOnLaunchChange
    val onCheckUpdates = actions.onCheckUpdates
    val onSaveUserPreset = actions.onSaveUserPreset
    val onDeleteUserPreset = actions.onDeleteUserPreset
    val onConfettiChange = actions.onConfettiChange
    val onBackgroundEffectChange = actions.onBackgroundEffectChange
    val onParticleSizeChange = actions.onParticleSizeChange
    val onParticleGlowChange = actions.onParticleGlowChange
    val onIncludeThirdPartyChange = actions.onIncludeThirdPartyChange
    val onOpenInstallSettings = actions.onOpenInstallSettings
    val onClearCache = actions.onClearCache
    val onRefreshCacheSize = actions.onRefreshCacheSize
    val onLoadInstalledApps = actions.onLoadInstalledApps
    val onPickInstalledApp = actions.onPickInstalledApp
    val onPickKeystoreFile = actions.onPickKeystoreFile
    val onUnlockKeystore = actions.onUnlockKeystore
    val onClearKeystore = actions.onClearKeystore
    // Single source of truth for "where am I": settings is a sixth
    // destination of the same enum, not a parallel boolean overlay.
    var destination by rememberSaveable(stateSaver = enumStateSaver(BottomTab.entries)) {
        mutableStateOf(BottomTab.START)
    }
    var previousTab by rememberSaveable(stateSaver = enumStateSaver(BottomTab.entries)) {
        mutableStateOf(BottomTab.START)
    }
    fun goTo(tab: BottomTab) {
        if (destination != BottomTab.SETTINGS) previousTab = destination
        destination = tab
    }
    var sortMode by rememberSaveable(stateSaver = enumStateSaver(SortMode.entries)) {
        mutableStateOf(SortMode.CONFIDENCE)
    }
    var quickFilter by rememberSaveable(stateSaver = enumStateSaver(QuickFilter.entries)) {
        mutableStateOf(QuickFilter.ALL)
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

    LaunchedEffect(destination) {
        if (destination == BottomTab.SETTINGS) onRefreshCacheSize()
    }
    LaunchedEffect(isScanning) {
        if (isScanning) {
            goTo(BottomTab.SCAN)
        }
    }
    LaunchedEffect(isHistoryView) {
        if (isHistoryView) {
            goTo(BottomTab.SCAN)
        }
    }

    val resetToStart: () -> Unit = {
        goTo(BottomTab.START)
        onReset()
    }

    BackHandler(
        enabled = destination != BottomTab.START
    ) {
        destination = if (destination == BottomTab.SETTINGS) previousTab else BottomTab.START
    }

    val selectedTab = destination

    // Shared tab actions for the bottom bar (phones) and side rail (expanded).
    val onStartTab: () -> Unit = {
        goTo(BottomTab.START)
    }
    val onScanTabAction: () -> Unit = {
        goTo(BottomTab.SCAN)
        findSignal++
    }
    val onPatchTab: () -> Unit = {
        goTo(BottomTab.PATCH)
    }
    val onHistoryTab: () -> Unit = {
        goTo(BottomTab.HISTORY)
    }
    val onSettingsTab: () -> Unit = {
        goTo(BottomTab.SETTINGS)
    }
    val windowWidth = with(LocalDensity.current) {
        LocalWindowInfo.current.containerSize.width.toDp()
    }
    val isExpanded = windowWidth >= 840.dp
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
                    .widthIn(max = if (isExpanded) 900.dp else 640.dp)
                    .fillMaxHeight()
                    .background(Color.Transparent)
                    // Reserve exactly the measured BottomNav height
                    // (scrim + pill + navigation-bar inset, reported via
                    // onHeightChanged) so scrolling content stops above
                    // the frosted pill instead of hiding behind it.
                    .padding(bottom = bottomReserveDp.dp)
            ) {
                if (destination == BottomTab.START) {
                    BrandingHeader()
                } else {
                    CompactHeader(
                        when {
                            destination == BottomTab.SETTINGS -> stringResource(R.string.header_settings)
                            destination == BottomTab.SCAN -> stringResource(R.string.header_scan)
                            destination == BottomTab.PATCH -> stringResource(R.string.header_patch)
                            destination == BottomTab.HISTORY -> stringResource(R.string.header_history)
                            else -> stringResource(R.string.header_start)
                        }
                    )
                }
                val tabMotionEnabled = rememberMotionEnabled()
                val tabFadeSpec = rememberAppSpringSnappy<Float>()
                val tabSlideSpec = rememberAppSpringSnappy<IntOffset>()
                // Per-tab saveable-state scopes: without this, switching
                // tabs disposes the outgoing tab's composition and loses
                // its scroll position, search query, filters and expanded
                // cards (rememberSaveable values are keyed to the holder
                // entry for the tab, restored on return).
                val tabStateHolder = rememberSaveableStateHolder()
                AnimatedContent(
                    targetState = destination,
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
                        onOpenCurrent = { goTo(BottomTab.SCAN) },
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
                            onOpenStart = { goTo(BottomTab.START) },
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
                            securityHardening = securityHardening,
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
                            onSecurityHardeningChange = onSecurityHardeningChange,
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
                                goTo(BottomTab.SCAN)
                                findSignal++
                            }
                        )
                    }
                    tab == BottomTab.HISTORY -> HistoryContent(
                        records = history,
                        onOpen = { rec ->
                            onOpenHistoryRecord(rec)
                            goTo(BottomTab.SCAN)
                        },
                        onRescan = { rec ->
                            onRescanHistoryRecord(rec)
                            goTo(BottomTab.SCAN)
                        },
                        onDelete = onDeleteHistory,
                        onClear = onClearHistory,
                        onCompareRecord = onCompareHistory,
                        onImportApk = onPickApk,
                        historyTotalCount = historyTotalCount,
                        historyPagingSourceFactory = historyPagingSourceFactory
                    )
                    tab == BottomTab.SCAN && noScan -> NoScanContent(
                        title = stringResource(R.string.empty_no_app_title),
                        message = stringResource(R.string.empty_no_app_body),
                        onPickApk = onPickApk,
                        onOpenStart = { goTo(BottomTab.START) },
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
                        apkFile = inspectionApkFile,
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
                        onOpenPatch = { goTo(BottomTab.PATCH) },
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
        modifier = Modifier
            .semantics { heading() }
            .padding(vertical = 3.dp),
        color = MaterialTheme.colorScheme.primary,
        style = MaterialTheme.typography.labelLarge.copy(
            fontWeight = FontWeight.Bold,
            fontSize = 11.sp,
            letterSpacing = 0.14.em
        )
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
