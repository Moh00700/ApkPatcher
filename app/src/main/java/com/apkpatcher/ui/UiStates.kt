package com.apkpatcher.ui

import com.apkpatcher.InstalledAppItem
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.AppInfo
import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.analyzer.TamperRisk
import com.apkpatcher.data.local.ScanRecord
import com.apkpatcher.patcher.ApkPatcher
import java.io.File

/**
 * Grouped UI state for [ScannerScreen], replacing its former 140-parameter
 * signature. `ScannerScreen` destructures these into same-named local vals
 * at the top of its body, so the screen logic is untouched; callers
 * (MainActivity) build one of each group from ViewModel state.
 */

/** Scan/import flow state: loaded app, scan session, findings, installed-app/split pickers. */
data class ScanUiState(
    val targetName: String?,
    val isImporting: Boolean = false,
    val isScanning: Boolean,
    val hasScanned: Boolean = false,
    val errorMessage: String?,
    val results: List<AnalysisResult>,
    val profile: AppProfile? = null,
    val plan: Map<String, ApkPatcher.PlannedPatch> = emptyMap(),
    val appInfo: AppInfo? = null,
    val inspectionApkFile: File? = null,
    val tamperRisks: List<TamperRisk> = emptyList(),
    val scanKey: Long = 0,
    val scanElapsedMs: Long = 0,
    val scanPhase: String = "",
    val scanProgress: Float = 0f,
    val installedApps: List<InstalledAppItem> = emptyList(),
    val isLoadingInstalledApps: Boolean = false,
    val splits: List<com.apkpatcher.util.SplitChoice> = emptyList(),
    val includeThirdParty: Boolean = false,
    val isHistoryView: Boolean = false,
    val canReloadHistory: Boolean = false,
    val updateWatchAlerts: List<UpdateAlert> = emptyList(),
    val availableUpdate: AvailableUpdate? = null,
)

/** Patch flow state: rename/package inputs, patch execution, reports, batch queue, presets. */
data class PatchUiState(
    val renameLabel: String = "",
    val packageId: String = "",
    val isPatching: Boolean,
    val patchStatus: String?,
    val patchedApkPath: String?,
    val patchReport: ApkPatcher.PatchReport? = null,
    val isDryRunning: Boolean = false,
    val dryRunResult: ApkPatcher.DryRunResult? = null,
    val installerTarget: String = "com.android.vending",
    val spoofInstallSource: Boolean = false,
    val spoofSignature: Boolean = false,
    val debuggableBackup: Boolean = false,
    val securityHardening: Boolean = false,
    val pairIpStripWarning: String? = null,
    val batchItems: List<BatchItem> = emptyList(),
    val batchRunning: Boolean = false,
    val userPresets: List<UserPreset> = emptyList(),
)

/** Settings-tab state: appearance, particles/battery, keystore, update-check and misc toggles. */
data class SettingsUiState(
    val autoSelectAll: Boolean = true,
    val saveHistory: Boolean = true,
    val learnPerPackage: Boolean = true,
    val learnedPackageCount: Int = 0,
    val confettiEnabled: Boolean = true,
    val backgroundEffect: BackgroundEffect = BackgroundEffect.CONFETTI,
    val particleSizeScale: Float = 1f,
    val particleGlowScale: Float = 1f,
    val appVersion: String = "",
    val batteryAwareParticles: Boolean = true,
    val smoothMotion: Boolean = false,
    val ambientTouchMode: AmbientTouchMode = AmbientTouchMode.GRAB,
    val batteryLevelPercent: Int = 100,
    val batteryCharging: Boolean = false,
    val powerSaveMode: Boolean = false,
    val patchCelebrationSignal: Int = 0,
    val onboardingSeen: Boolean = false,
    val hapticsEnabled: Boolean = true,
    val themeMode: ThemeMode = ThemeMode.CLASSIC,
    val themeStyle: ThemeStyle = ThemeStyle.DARK,
    val dynamicColor: Boolean = false,
    val textSizePercent: Int = 100,
    val cacheSizeBytes: Long = 0,
    val checkUpdatesOnLaunch: Boolean = false,
    val updateCheckStatus: String? = null,
    val keystoreFileName: String? = null,
    val keystoreActive: Boolean = false,
    val keystoreFingerprint: String? = null,
)

/** History/diff state: saved records, scan-diff payloads, paging source factory. */
data class HistoryUiState(
    val history: List<ScanRecord> = emptyList(),
    val scanDiff: HistoryDiff? = null,
    val scanDiffTitle: String? = null,
    val historyTotalCount: Int = 0,
    val historyPagingSourceFactory: (String, HistoryOutcomeFilter) -> androidx.paging.PagingSource<Int, ScanRecord>,
)

/** Every callback ScannerScreen needs, grouped so the screen signature stays at six parameters. */
data class ScannerActions(
    val onTextSizePercentChange: (Int) -> Unit = {},
    val onThemeModeChange: (ThemeMode) -> Unit = {},
    val onThemeStyleChange: (ThemeStyle) -> Unit = {},
    val onDynamicColorChange: (Boolean) -> Unit = {},
    val onPickApk: () -> Unit,
    val onScan: () -> Unit = {},
    val onCancelScan: () -> Unit,
    val onRenameLabelChange: (String) -> Unit = {},
    val onPackageIdChange: (String) -> Unit = {},
    val onAutoPatch: (List<AnalysisResult>, String?, String?, String) -> Unit,
    val onDryRun: (List<AnalysisResult>, String?, String?, String) -> Unit = { _, _, _, _ -> },
    val onConfirmPairIpStrip: () -> Unit = {},
    val onDismissPairIpStrip: () -> Unit = {},
    val onInstall: () -> Unit,
    val onShareReport: () -> Unit = {},
    val onExportReport: () -> Unit = {},
    val onExportReportJson: () -> Unit = {},
    val onShareApk: () -> Unit = {},
    val onExportApk: () -> Unit = {},
    val onReset: () -> Unit,
    val onDismissError: () -> Unit,
    val onOpenHistoryRecord: (ScanRecord) -> Unit = {},
    val onRescanHistoryRecord: (ScanRecord) -> Unit = {},
    val onReloadHistory: () -> Unit = {},
    val onDeleteHistory: (Long) -> Unit = {},
    val onClearHistory: () -> Unit = {},
    val onAutoSelectAllChange: (Boolean) -> Unit = {},
    val onSpoofInstallSourceChange: (Boolean) -> Unit = {},
    val onSpoofSignatureChange: (Boolean) -> Unit = {},
    val onDebuggableBackupChange: (Boolean) -> Unit = {},
    val onSecurityHardeningChange: (Boolean) -> Unit = {},
    val onPickMergeBundle: () -> Unit = {},
    val onInstallerTargetChange: (String) -> Unit = {},
    val onSaveHistoryChange: (Boolean) -> Unit = {},
    val onLearnPerPackageChange: (Boolean) -> Unit = {},
    val onClearPackageMemory: () -> Unit = {},
    val onBatteryAwareParticlesChange: (Boolean) -> Unit = {},
    val onSmoothMotionChange: (Boolean) -> Unit = {},
    val onAmbientTouchModeChange: (AmbientTouchMode) -> Unit = {},
    val onOnboardingSeenChange: (Boolean) -> Unit = {},
    val onRestoreOriginal: () -> Unit = {},
    val onHapticsChange: (Boolean) -> Unit = {},
    val onExportDiagnostics: (Boolean) -> Unit = {},
    val onExportKeystore: (String) -> Unit = {},
    val onGeneratePortableKey: (String) -> Unit = {},
    val onResetSettings: () -> Unit = {},
    val onToggleSplit: (String, Boolean) -> Unit = { _, _ -> },
    val onCompareHistory: (ScanRecord) -> Unit = {},
    val onDismissScanDiff: () -> Unit = {},
    val onPickBatchFiles: () -> Unit = {},
    val onRunBatch: () -> Unit = {},
    val onCancelBatch: () -> Unit = {},
    val onRemoveBatchItem: (String) -> Unit = {},
    val onClearBatch: () -> Unit = {},
    val onCheckUpdatesOnLaunchChange: (Boolean) -> Unit = {},
    val onCheckUpdates: () -> Unit = {},
    val onSaveUserPreset: (String, Set<AnalysisResult.Type>, Boolean) -> Unit = { _, _, _ -> },
    val onDeleteUserPreset: (String) -> Unit = {},
    val onConfettiChange: (Boolean) -> Unit = {},
    val onBackgroundEffectChange: (BackgroundEffect) -> Unit = {},
    val onParticleSizeChange: (Float) -> Unit = {},
    val onParticleGlowChange: (Float) -> Unit = {},
    val onIncludeThirdPartyChange: (Boolean) -> Unit = {},
    val onOpenInstallSettings: () -> Unit = {},
    val onClearCache: () -> Unit = {},
    val onRefreshCacheSize: () -> Unit = {},
    val onLoadInstalledApps: () -> Unit = {},
    val onPickInstalledApp: (String) -> Unit = {},
    val onPickKeystoreFile: () -> Unit = {},
    val onUnlockKeystore: (String) -> Unit = {},
    val onClearKeystore: () -> Unit = {},
)
