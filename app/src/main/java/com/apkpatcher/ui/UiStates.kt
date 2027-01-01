package com.apkpatcher.ui

import com.apkpatcher.InstalledAppItem
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.AppInfo
import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.analyzer.TamperRisk
import com.apkpatcher.data.local.ScanRecord
import com.apkpatcher.patcher.ApkPatcher

/**
 * Grouped UI state for [ScannerScreen], replacing its former 140-parameter
 * signature. `ScannerScreen` destructures these into same-named local vals
 * at the top of its body, so the screen logic is untouched; callers
 * (MainActivity) build one of each group from ViewModel state.
 */

/** Scan/import flow state: loaded app, scan session, findings, installed-app/split pickers. */
data class ScanUiState(
    targetName: String?,
    isImporting: Boolean = false,
    isScanning: Boolean,
    hasScanned: Boolean = false,
    errorMessage: String?,
    results: List<AnalysisResult>,
    profile: AppProfile? = null,
    plan: Map<String, ApkPatcher.PlannedPatch> = emptyMap(),
    appInfo: AppInfo? = null,
    tamperRisks: List<TamperRisk> = emptyList(),
    scanKey: Long = 0,
    scanElapsedMs: Long = 0,
    scanPhase: String = "",
    scanProgress: Float = 0f,
    installedApps: List<InstalledAppItem> = emptyList(),
    isLoadingInstalledApps: Boolean = false,
    splits: List<com.apkpatcher.util.SplitChoice> = emptyList(),
    includeThirdParty: Boolean = false,
    isHistoryView: Boolean = false,
    canReloadHistory: Boolean = false,
    updateWatchAlerts: List<UpdateAlert> = emptyList(),
    availableUpdate: AvailableUpdate? = null,
)

/** Patch flow state: rename/package inputs, patch execution, reports, batch queue, presets. */
data class PatchUiState(
    renameLabel: String = "",
    packageId: String = "",
    isPatching: Boolean,
    patchStatus: String?,
    patchedApkPath: String?,
    patchReport: ApkPatcher.PatchReport? = null,
    isDryRunning: Boolean = false,
    dryRunResult: ApkPatcher.DryRunResult? = null,
    installerTarget: String = "com.android.vending",
    spoofInstallSource: Boolean = false,
    spoofSignature: Boolean = false,
    debuggableBackup: Boolean = false,
    pairIpStripWarning: String? = null,
    batchItems: List<BatchItem> = emptyList(),
    batchRunning: Boolean = false,
    userPresets: List<UserPreset> = emptyList(),
)

/** Settings-tab state: appearance, particles/battery, keystore, update-check and misc toggles. */
data class SettingsUiState(
    autoSelectAll: Boolean = true,
    saveHistory: Boolean = true,
    learnPerPackage: Boolean = true,
    learnedPackageCount: Int = 0,
    confettiEnabled: Boolean = true,
    backgroundEffect: BackgroundEffect = BackgroundEffect.CONFETTI,
    particleSizeScale: Float = 1f,
    particleGlowScale: Float = 1f,
    appVersion: String = "",
    batteryAwareParticles: Boolean = true,
    smoothMotion: Boolean = false,
    ambientTouchMode: AmbientTouchMode = AmbientTouchMode.GRAB,
    batteryLevelPercent: Int = 100,
    batteryCharging: Boolean = false,
    powerSaveMode: Boolean = false,
    patchCelebrationSignal: Int = 0,
    onboardingSeen: Boolean = false,
    hapticsEnabled: Boolean = true,
    themeMode: ThemeMode = ThemeMode.CLASSIC,
    themeStyle: ThemeStyle = ThemeStyle.DARK,
    dynamicColor: Boolean = false,
    textSizePercent: Int = 100,
    cacheSizeBytes: Long = 0,
    checkUpdatesOnLaunch: Boolean = false,
    updateCheckStatus: String? = null,
    keystoreFileName: String? = null,
    keystoreActive: Boolean = false,
    keystoreFingerprint: String? = null,
)

/** History/diff state: saved records, scan-diff payloads, paging source factory. */
data class HistoryUiState(
    history: List<ScanRecord> = emptyList(),
    scanDiff: HistoryDiff? = null,
    scanDiffTitle: String? = null,
    historyTotalCount: Int = 0,
    historyPagingSourceFactory: (String, HistoryOutcomeFilter) -> androidx.paging.PagingSource<Int, ScanRecord>,
)

/** Every callback ScannerScreen needs, grouped so the screen signature stays at six parameters. */
data class ScannerActions(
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
    onToggleSplit: (String, Boolean) -> Unit = { _, _ -> },
    onCompareHistory: (ScanRecord) -> Unit = {},
    onDismissScanDiff: () -> Unit = {},
    onPickBatchFiles: () -> Unit = {},
    onRunBatch: () -> Unit = {},
    onCancelBatch: () -> Unit = {},
    onRemoveBatchItem: (String) -> Unit = {},
    onClearBatch: () -> Unit = {},
    onCheckUpdatesOnLaunchChange: (Boolean) -> Unit = {},
    onCheckUpdates: () -> Unit = {},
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
    onPickKeystoreFile: () -> Unit = {},
    onUnlockKeystore: (String) -> Unit = {},
    onClearKeystore: () -> Unit = {},
)
