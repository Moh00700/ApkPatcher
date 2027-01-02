package com.apkpatcher

import android.content.BroadcastReceiver
import android.content.Context
import androidx.core.graphics.drawable.toDrawable
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.core.content.ContextCompat
import com.apkpatcher.ui.ApkPatcherTheme
import com.apkpatcher.ui.ScannerScreen
import com.apkpatcher.ui.ScannerActions
import com.apkpatcher.ui.HistoryUiState
import com.apkpatcher.ui.SettingsUiState
import com.apkpatcher.ui.PatchUiState
import com.apkpatcher.ui.ScanUiState
import dagger.hilt.android.AndroidEntryPoint

/**
 * Thin Activity shell: owns the activity-result launchers and the install
 * BroadcastReceiver (which must live in an Activity), and delegates all
 * session state and operations to [ScannerViewModel] so they survive
 * configuration changes such as rotation.
 */
@AndroidEntryPoint
class MainActivity : ComponentActivity() {

    private val viewModel: ScannerViewModel by viewModels()

    private val exportReportLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri: Uri? ->
        viewModel.onExportReportResult(uri)
    }

    private val exportApkLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri: Uri? ->
        viewModel.onExportApkResult(uri)
    }

    private val exportKeystoreLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/x-pkcs12")
    ) { uri: Uri? ->
        viewModel.onExportKeystoreResult(uri)
    }

    private val pickApk = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        viewModel.onApkPicked(uri)
    }

    private val pickMergeBundle = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        viewModel.onMergeBundlePicked(uri)
    }

    private val pickBatchFiles = registerForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments()
    ) { uris: List<Uri> ->
        if (uris.isNotEmpty()) viewModel.enqueueBatch(uris)
    }

    private val pickKeystore = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        viewModel.onKeystoreFilePicked(uri)
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* Denial just hides the progress notification; the service still runs. */ }

    private val installReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent != null) viewModel.handleInstallResult(intent)
        }
    }

    private val batteryReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            viewModel.refreshBatteryState()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // First-frame window color: repaint the last applied scheme
        // background (persisted by ApkPatcherTheme) before setContent so
        // non-Classic themes don't flash the colors.xml fallback.
        try {
            val persistedBg = getSharedPreferences("theme_window", Context.MODE_PRIVATE)
                .getInt("window_bg_color", Int.MIN_VALUE)
            if (persistedBg != Int.MIN_VALUE) {
                window.setBackgroundDrawable(persistedBg.toDrawable())
            }
        } catch (_: Throwable) {
        }
        enableEdgeToEdge()
        // No solid scrim behind the system navigation buttons: the area
        // under the floating navbar stays transparent (page/particles show
        // through) instead of a fixed dark background strip.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            window.isNavigationBarContrastEnforced = false
        }
        ContextCompat.registerReceiver(
            this,
            installReceiver,
            IntentFilter(ACTION_INSTALL_RESULT),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        // Battery-aware particles + diagnostics: keep the snapshot fresh
        // on level/charging/power-save changes.
        ContextCompat.registerReceiver(
            this,
            batteryReceiver,
            IntentFilter().apply {
                addAction(Intent.ACTION_BATTERY_CHANGED)
                addAction(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
            },
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        viewModel.refreshBatteryState()

        viewModel.bindLaunchers(
            exportReport = { exportReportLauncher.launch(it) },
            exportApk = { exportApkLauncher.launch(it) },
            exportKeystore = { exportKeystoreLauncher.launch(it) },
            requestNotification = {
                // Literal permission string avoids InlinedApi when minSdk < 33;
                // ScannerViewModel calls this only on Android 13+.
                notificationPermissionLauncher.launch("android.permission.POST_NOTIFICATIONS")
            }
        )

        if (savedInstanceState == null) {
            viewModel.handleIncomingIntent(intent)
        }

        val selfVersion = viewModel.selfVersionString()

        setContent {
            ApkPatcherTheme(
                mode = viewModel.themeModeState.value,
                style = viewModel.themeStyleState.value,
                dynamicColor = viewModel.dynamicColorState.value,
                textSizePercent = viewModel.textSizePercentState.intValue
            ) {
                ScannerScreen(
                    scan = ScanUiState(
                        targetName = viewModel.targetName.value,
                        isImporting = viewModel.isImporting.value,
                        isScanning = viewModel.isScanning.value,
                        hasScanned = viewModel.hasScanned.value,
                        errorMessage = viewModel.errorMessage.value,
                        results = viewModel.results,
                        profile = viewModel.profileState.value,
                        plan = viewModel.plans.value,
                        appInfo = viewModel.appInfoState.value,
                        inspectionApkFile = viewModel.inspectionApkFile,
                        tamperRisks = viewModel.tamperRisks.value,
                        scanKey = viewModel.scanKey.longValue,
                        scanElapsedMs = viewModel.scanElapsedMs.longValue,
                        scanPhase = viewModel.scanPhase.value,
                        scanProgress = viewModel.scanProgress.floatValue,
                        installedApps = viewModel.installedApps,
                        isLoadingInstalledApps = viewModel.isLoadingInstalledApps.value,
                        splits = viewModel.splitChoices,
                        includeThirdParty = viewModel.includeThirdParty.value,
                        isHistoryView = viewModel.historyView.value,
                        canReloadHistory = viewModel.canReloadHistory.value,
                        updateWatchAlerts = viewModel.updateWatchAlerts,
                        availableUpdate = viewModel.availableUpdate.value,
                    ),
                    patch = PatchUiState(
                        renameLabel = viewModel.renameLabel.value,
                        packageId = viewModel.packageId.value,
                        isPatching = viewModel.isPatching.value,
                        patchStatus = viewModel.patchStatus.value,
                        patchedApkPath = viewModel.patchedApk.value?.absolutePath,
                        patchReport = viewModel.patchReport.value,
                        isDryRunning = viewModel.isDryRunning.value,
                        dryRunResult = viewModel.dryRunResult.value,
                        installerTarget = viewModel.installerTarget.value,
                        spoofInstallSource = viewModel.spoofInstallSource.value,
                        spoofSignature = viewModel.spoofSignature.value,
                        debuggableBackup = viewModel.debuggableBackup.value,
                        securityHardening = viewModel.securityHardening.value,
                        pairIpStripWarning = viewModel.pairIpStripWarning.value,
                        batchItems = viewModel.batchItems,
                        batchRunning = viewModel.batchRunning.value,
                        userPresets = viewModel.userPresets,
                    ),
                    settings = SettingsUiState(
                        autoSelectAll = viewModel.autoSelectAll.value,
                        saveHistory = viewModel.saveHistory.value,
                        learnPerPackage = viewModel.learnPerPackage.value,
                        learnedPackageCount = viewModel.learnedPackageCount.intValue,
                        confettiEnabled = viewModel.confettiEnabled.value,
                        backgroundEffect = viewModel.backgroundEffectState.value,
                        particleSizeScale = viewModel.particleSizeScale.floatValue,
                        particleGlowScale = viewModel.particleGlowScale.floatValue,
                        appVersion = selfVersion,
                        batteryAwareParticles = viewModel.batteryAwareParticles.value,
                        smoothMotion = viewModel.smoothMotion.value,
                        ambientTouchMode = viewModel.ambientTouchModeState.value,
                        batteryLevelPercent = viewModel.batteryLevelPercent.intValue,
                        batteryCharging = viewModel.batteryCharging.value,
                        powerSaveMode = viewModel.powerSaveMode.value,
                        patchCelebrationSignal = viewModel.patchCelebrationSignal.intValue,
                        onboardingSeen = viewModel.onboardingSeen.value,
                        hapticsEnabled = viewModel.hapticsEnabled.value,
                        themeMode = viewModel.themeModeState.value,
                        themeStyle = viewModel.themeStyleState.value,
                        dynamicColor = viewModel.dynamicColorState.value,
                        textSizePercent = viewModel.textSizePercentState.intValue,
                        cacheSizeBytes = viewModel.cacheSizeBytes.longValue,
                        checkUpdatesOnLaunch = viewModel.checkUpdatesOnLaunch.value,
                        updateCheckStatus = viewModel.updateCheckStatus.value,
                        keystoreFileName = viewModel.keystoreFileName.value,
                        keystoreActive = viewModel.keystoreActive.value,
                        keystoreFingerprint = viewModel.keystoreFingerprint.value,
                    ),
                    historyState = HistoryUiState(
                        history = viewModel.historyState,
                        scanDiff = viewModel.scanDiff.value,
                        scanDiffTitle = viewModel.scanDiffTitle.value,
                        historyTotalCount = viewModel.historyTotalCount.intValue,
                        historyPagingSourceFactory = { q, f -> viewModel.historyPagingSource(q, f) },
                    ),
                    actions = ScannerActions(
                        onTextSizePercentChange = viewModel::onTextSizePercentChange,
                        onThemeModeChange = viewModel::onThemeModeChange,
                        onThemeStyleChange = viewModel::onThemeStyleChange,
                        onDynamicColorChange = viewModel::onDynamicColorChange,
                        onPickApk = { pickApk.launch(arrayOf("*/*")) },
                        onScan = viewModel::startScan,
                        onCancelScan = viewModel::cancelScan,
                        onRenameLabelChange = { viewModel.renameLabel.value = it },
                        onPackageIdChange = { viewModel.packageId.value = it },
                        onAutoPatch = { sel, rename, pkg, installer ->
                        viewModel.autoPatch(sel, rename, pkg, installer)
                    },
                        onDryRun = { sel, rename, pkg, installer ->
                        viewModel.dryRun(sel, rename, pkg, installer)
                    },
                        onConfirmPairIpStrip = viewModel::confirmPairIpStripPatch,
                        onDismissPairIpStrip = viewModel::dismissPairIpStripPatch,
                        onInstall = viewModel::installPatched,
                        onRestoreOriginal = viewModel::restoreOriginal,
                        onShareReport = viewModel::sharePatchReport,
                        onExportReport = viewModel::exportPatchReport,
                        onExportReportJson = viewModel::exportPatchReportJson,
                        onShareApk = viewModel::sharePatchedApk,
                        onExportApk = viewModel::exportPatchedApk,
                        onReset = viewModel::reset,
                        onDismissError = viewModel::clearError,
                        onOpenHistoryRecord = viewModel::openHistoryRecord,
                        onRescanHistoryRecord = viewModel::rescanHistoryRecord,
                        onReloadHistory = viewModel::reloadCurrentHistory,
                        onDeleteHistory = viewModel::deleteHistory,
                        onClearHistory = viewModel::clearHistory,
                        onAutoSelectAllChange = viewModel::onAutoSelectAllChange,
                        onSpoofInstallSourceChange = viewModel::onSpoofInstallSourceChange,
                        onSpoofSignatureChange = viewModel::onSpoofSignatureChange,
                        onDebuggableBackupChange = viewModel::onDebuggableBackupChange,
                        onSecurityHardeningChange = viewModel::onSecurityHardeningChange,
                        onPickMergeBundle = { pickMergeBundle.launch(arrayOf("*/*")) },
                        onInstallerTargetChange = viewModel::onInstallerTargetChange,
                        onSaveHistoryChange = viewModel::onSaveHistoryChange,
                        onLearnPerPackageChange = viewModel::onLearnPerPackageChange,
                        onClearPackageMemory = viewModel::clearPackageMemory,
                        onBatteryAwareParticlesChange = viewModel::onBatteryAwareParticlesChange,
                        onSmoothMotionChange = viewModel::onSmoothMotionChange,
                        onAmbientTouchModeChange = viewModel::onAmbientTouchModeChange,
                        onOnboardingSeenChange = viewModel::onOnboardingSeenChange,
                        onHapticsChange = viewModel::onHapticsChange,
                        onExportDiagnostics = viewModel::exportDiagnostics,
                        onResetSettings = viewModel::resetSettingsToDefaults,
                        onToggleSplit = viewModel::setSplitExcluded,
                        onCompareHistory = viewModel::compareHistoryRecord,
                        onDismissScanDiff = viewModel::dismissScanDiff,
                        onPickBatchFiles = { pickBatchFiles.launch(arrayOf("*/*")) },
                        onRunBatch = viewModel::runBatchQueue,
                        onCancelBatch = viewModel::cancelBatchQueue,
                        onRemoveBatchItem = viewModel::removeBatchItem,
                        onClearBatch = viewModel::clearBatchQueue,
                        onCheckUpdatesOnLaunchChange = viewModel::onCheckUpdatesOnLaunchChange,
                        onCheckUpdates = { viewModel.checkForUpdates(manual = true) },
                        onSaveUserPreset = viewModel::saveUserPreset,
                        onDeleteUserPreset = viewModel::deleteUserPreset,
                        onConfettiChange = viewModel::onConfettiChange,
                        onBackgroundEffectChange = viewModel::onBackgroundEffectChange,
                        onParticleSizeChange = viewModel::onParticleSizeChange,
                        onParticleGlowChange = viewModel::onParticleGlowChange,
                        onIncludeThirdPartyChange = viewModel::onIncludeThirdPartyChange,
                        onOpenInstallSettings = viewModel::requestInstallPermission,
                        onClearCache = viewModel::clearCache,
                        onRefreshCacheSize = viewModel::refreshCacheSize,
                        onLoadInstalledApps = viewModel::loadInstalledApps,
                        onPickInstalledApp = viewModel::importInstalledApp,
                        onPickKeystoreFile = {
                        pickKeystore.launch(arrayOf("application/x-pkcs12", "application/octet-stream", "*/*"))
                    },
                        onUnlockKeystore = viewModel::importKeystoreWithPassword,
                        onClearKeystore = viewModel::clearImportedKeystore,
                        onExportKeystore = viewModel::exportKeystoreWithPassword,
                        onGeneratePortableKey = viewModel::generatePortableKeystore,
                    ),
                    selectedFindings = viewModel.selectedFindings
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        viewModel.handleIncomingIntent(intent)
    }

    override fun onStop() {
        // Persist the session so background process death (Android may
        // kill a cached process within seconds under memory pressure)
        // does not reset the app to zero on return.
        viewModel.persistSession()
        super.onStop()
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(installReceiver) }
        runCatching { unregisterReceiver(batteryReceiver) }
        super.onDestroy()
    }
}
