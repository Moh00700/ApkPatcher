package com.apkpatcher

import android.app.ActivityManager
import android.app.PendingIntent
import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.BatteryManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import android.util.Log
import android.widget.Toast
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.core.content.FileProvider
import androidx.core.content.IntentCompat
import androidx.core.content.edit
import androidx.core.net.toUri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.ApkAnalyzer
import com.apkpatcher.analyzer.AppInfo
import com.apkpatcher.analyzer.AppInfoReader
import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.analyzer.AppProfiler
import com.apkpatcher.analyzer.AssetGateScanner
import com.apkpatcher.analyzer.CertificateReader
import com.apkpatcher.analyzer.EngineWorkflowScanner
import com.apkpatcher.analyzer.NativeResourceScanner
import com.apkpatcher.analyzer.PackageMemoryEntry
import com.apkpatcher.analyzer.PackageMemoryLogic
import com.apkpatcher.analyzer.PairIpDisabler
import com.apkpatcher.analyzer.PairIpNativePatcher
import com.apkpatcher.analyzer.TamperDetector
import com.apkpatcher.analyzer.TamperRisk
import com.apkpatcher.analyzer.decodeAppIcon
import com.apkpatcher.analyzer.encodeAppIconBase64
import com.apkpatcher.data.SettingsRepository
import com.apkpatcher.data.SettingsKeys
import com.apkpatcher.data.TypedSettings
import com.apkpatcher.data.local.ScanHistoryDao
import com.apkpatcher.data.local.ScanRecord
import com.apkpatcher.patcher.ApkPatcher
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.workDataOf
import com.apkpatcher.patcher.PatchWorker
import com.apkpatcher.ui.HistoryOutcomeFilter
import androidx.paging.PagingSource
import com.apkpatcher.patcher.WorkerPatchResult
import kotlinx.coroutines.flow.first
import com.apkpatcher.patcher.DeviceApkSigner
import com.apkpatcher.patcher.ManifestRenamer
import com.apkpatcher.ui.AmbientTouchMode
import com.apkpatcher.ui.AvailableUpdate
import com.apkpatcher.ui.BackgroundEffect
import com.apkpatcher.ui.BatchItem
import com.apkpatcher.ui.BatchItemStatus
import com.apkpatcher.ui.ScanProgressLogic
import com.apkpatcher.ui.UpdateAlert
import com.apkpatcher.ui.UserPreset
import com.apkpatcher.ui.findAvailableUpdates
import com.apkpatcher.ui.parseLatestRelease
import com.apkpatcher.ui.ThemeMode
import com.apkpatcher.ui.ThemeStyle
import com.apkpatcher.ui.isAutoPatchable
import com.apkpatcher.ui.isRecommendedGate
import com.apkpatcher.util.AppError
import com.apkpatcher.util.AppErrors
import com.apkpatcher.util.AppJson
import com.apkpatcher.util.AppLog
import com.apkpatcher.util.ApkBundle
import com.apkpatcher.util.ApkContainer
import com.apkpatcher.util.FileUtil
import com.apkpatcher.util.ignoringFailure
import com.apkpatcher.util.MemoryWatchdogLogic
import com.apkpatcher.util.ScanCacheKey
import com.apkpatcher.util.ScanCacheStore
import com.apkpatcher.util.SplitChoice
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.text.SimpleDateFormat
import java.util.UUID
import java.util.Date
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import javax.inject.Inject

internal const val ACTION_INSTALL_RESULT = "com.apkpatcher.INSTALL_RESULT"

private const val PREFS_NAME = "apkpatcher_settings"
private const val MAX_RELEASE_JSON_BYTES = 1L * 1024 * 1024

/**
 * Bump whenever analyzer detection logic changes materially: session
 * snapshots from older versions are discarded on restore so stale
 * findings can never be patched as if they were freshly scanned.
 * (v1: purchase-map supplementary pass + confidence-floor exemption.
 *  v2: app roots include the real manifest package — a bundled library
 *  package used to outvote it and hide readable app classes (a billing
 *  Activity in the app's own package dropped out of the scan).
 *  v3: delegate gates require pure pass-through shape; boolean "show*"
 *  UI predicates (e.g. a showLock() visibility check) are no longer
 *  force-true findings.
 *  v4: windowed evidence, generalized storage backends, SDK identity,
 *  mutableStateOf sites, deobfuscated strings, score breakdowns.)
 */
private const val SESSION_ANALYZER_VERSION = 4

/**
 * Session state and operations for the scanner screen.
 *
 * Formerly held by MainActivity as plain Activity fields, which meant a
 * rotation (Activity recreation) wiped the scan results, selection and any
 * running job's UI state. As a ViewModel this survives configuration
 * changes; viewModelScope replaces the old hand-rolled MainScope (cancelled
 * in onDestroy) and is cancelled automatically when the ViewModel is cleared.
 * Activity-only work (activity-result launchers, the install BroadcastReceiver,
 * setContent) stays in MainActivity and delegates here.
 */
/** One launchable installed app offered by the installed-app picker. */
data class InstalledAppItem(
    val label: String,
    val packageName: String,
    val sizeBytes: Long
)


@HiltViewModel
class ScannerViewModel @Inject constructor(
    private val historyDao: ScanHistoryDao,
    @param:ApplicationContext private val appContext: Context
) : ViewModel() {

    val results = mutableStateListOf<AnalysisResult>()
    val isImporting = mutableStateOf(false)
    val isScanning = mutableStateOf(false)
    val hasScanned = mutableStateOf(false)
    val renameLabel = mutableStateOf("")
    val packageId = mutableStateOf("")
    val isPatching = mutableStateOf(false)
    val patchStatus = mutableStateOf<String?>(null)
    val patchedApk = mutableStateOf<File?>(null)
    val patchReport = mutableStateOf<ApkPatcher.PatchReport?>(null)
    val isDryRunning = mutableStateOf(false)
    val dryRunResult = mutableStateOf<ApkPatcher.DryRunResult?>(null)
    val targetName = mutableStateOf<String?>(null)
    val errorMessage = mutableStateOf<String?>(null)
    /** Latest failure as a sealed [AppError] (message shown via [errorMessage]). */
    val lastError = mutableStateOf<AppError?>(null)
    /** Latest scan-vs-scan comparison, when the user opened Diff. */
    val scanDiff = mutableStateOf<com.apkpatcher.ui.HistoryDiff?>(null)
    val scanDiffTitle = mutableStateOf<String?>(null)
    /** Check-for-updates toggle (Settings); checked on launch when on. */
    val checkUpdatesOnLaunch = mutableStateOf(false)
    /** User-defined patch presets persisted in DataStore. */
    val userPresets = mutableStateListOf<UserPreset>()
    /** Latest available ApkPatcher release, when newer than this build. */
    val availableUpdate = mutableStateOf<AvailableUpdate?>(null)
    val updateCheckStatus = mutableStateOf<String?>(null)
    /** Watched packages whose installed version outdates the last scan. */
    val updateWatchAlerts = mutableStateListOf<UpdateAlert>()
    /** Batch queue items (scan + auto-patch recommended gates, sequentially). */
    val batchItems = mutableStateListOf<BatchItem>()
    val batchRunning = mutableStateOf(false)
    private val batchFiles = mutableMapOf<String, File>()
    private var batchJob: Job? = null
    @Volatile
    private var updateCheckInFlight = false
    /** Set by share-target one-tap patch; consumed when the scan lands. */
    private var sharePatchPending = false
    val profileState = mutableStateOf<AppProfile?>(null)
    val plans = mutableStateOf<Map<String, ApkPatcher.PlannedPatch>>(emptyMap())
    val appInfoState = mutableStateOf<AppInfo?>(null)
    val tamperRisks = mutableStateOf<List<TamperRisk>>(emptyList())
    /** Non-null while the PairIP manifest-stripping confirmation is showing. */
    val pairIpStripWarning = mutableStateOf<String?>(null)
    private var pendingStripSelected: List<AnalysisResult>? = null
    private var pendingStripRename: String? = null
    private var pendingStripPackage: String? = null
    private var pendingStripInstaller: String? = null
    val historyState = mutableStateListOf<ScanRecord>()
    /** Total saved-history count (subtitle), independent of the recent-50 window. */
    val historyTotalCount = mutableIntStateOf(0)

    /** Paging source for the history list (search/outcome filtered in SQL). */
    fun historyPagingSource(
        query: String,
        filter: HistoryOutcomeFilter
    ): PagingSource<Int, ScanRecord> = historyDao.pagingSource(
        pattern = query.trim().lowercase(),
        filterPatchable = filter == HistoryOutcomeFilter.PATCHABLE,
        filterRoot = filter == HistoryOutcomeFilter.ROOT_GATES
    )
    val autoSelectAll = mutableStateOf(true)
    val learnPerPackage = mutableStateOf(true)
    /** Packages with at least one applied signature in the learned memory. */
    val learnedPackageCount = mutableIntStateOf(0)
    internal var packageMemory: MutableMap<String, PackageMemoryEntry> = mutableMapOf()
    val spoofInstallSource = mutableStateOf(false)
    val spoofSignature = mutableStateOf(false)
    val debuggableBackup = mutableStateOf(false)
    val installerTarget = mutableStateOf("com.android.vending")
    val cacheSizeBytes = mutableLongStateOf(0L)
    val keystoreFileName = mutableStateOf<String?>(null)
    val keystoreActive = mutableStateOf(false)
    val keystoreFingerprint = mutableStateOf<String?>(null)
    private var pendingKeystoreFile: File? = null
    val installedApps = mutableStateListOf<InstalledAppItem>()
    val isLoadingInstalledApps = mutableStateOf(false)
    val themeModeState = mutableStateOf(ThemeMode.CLASSIC)
    val themeStyleState = mutableStateOf(ThemeStyle.DARK)
    val dynamicColorState = mutableStateOf(false)
    val textSizePercentState = mutableIntStateOf(100)
    val saveHistory = mutableStateOf(true)
    val confettiEnabled = mutableStateOf(false)
    val backgroundEffectState = mutableStateOf(BackgroundEffect.CONFETTI)
    val particleSizeScale = mutableFloatStateOf(1f)
    val particleGlowScale = mutableFloatStateOf(1f)
    val includeThirdParty = mutableStateOf(false)
    val historyView = mutableStateOf(false)
    val canReloadHistory = mutableStateOf(false)
    val currentHistoryUri = mutableStateOf<String?>(null)
    val scanKey = mutableLongStateOf(0L)
    /** Live scan timer: ticks while scanning, holds the final duration after. */
    val scanElapsedMs = mutableLongStateOf(0L)
    /** Current scan phase label shown in the UI ("" when idle). */
    val scanPhase = mutableStateOf("")
    /** Determinate scan progress 0..1 derived from phase events (see [ScanProgressLogic]). */
    val scanProgress = mutableFloatStateOf(0f)
    /** Battery-aware particles toggle (Settings). */
    val batteryAwareParticles = mutableStateOf(true)
    /** "Smooth motion": unlock 120 Hz ambient animation even on battery. */
    val smoothMotion = mutableStateOf(false)
    /** How ambient particles react to touches (Settings). */
    val ambientTouchModeState = mutableStateOf(AmbientTouchMode.GRAB)
    private var updateCheckLaunched = false
    /** First-run onboarding card seen/dismissed (persisted). */
    val onboardingSeen = mutableStateOf(false)
    /** Bumped on each successful patch for the celebration spark burst. */
    val patchCelebrationSignal = mutableIntStateOf(0)
    /** Consistent haptics master toggle (Settings). */
    val hapticsEnabled = mutableStateOf(true)
    /** Latest battery snapshot for the particle policy and diagnostics. */
    /** Times the memory watchdog stopped a scan early this session. */
    val memoryWatchdogTrips = mutableIntStateOf(0)
    /** Split file names excluded via the split picker for the active bundle. */
    val excludedSplitNames = mutableStateOf<Set<String>>(emptySet())
    /** Split choices for the picker UI (name, size, currently excluded). */
    val splitChoices: List<SplitChoice>
        get() = activeBundle?.splits?.map { file ->
            SplitChoice(file.name, file.length(), file.name in excludedSplitNames.value)
        } ?: emptyList()

    /**
     * Includes/excludes one split for scanning and patching. Changing
     * the selection invalidates any current scan (results are cleared;
     * the extracted bundle itself is unchanged).
     */
    fun setSplitExcluded(name: String, excluded: Boolean) {
        val updated = if (excluded) {
            excludedSplitNames.value + name
        } else {
            excludedSplitNames.value - name
        }
        excludedSplitNames.value = updated
        activeBundle = activeBundle?.copy(excludedSplitNames = updated)
        results.clear()
        plans.value = emptyMap()
        selectedFindings.clear()
        hasScanned.value = false
        scanProgress.floatValue = 0f
        patchedApk.value = null
        patchReport.value = null
        dryRunResult.value = null
        isDryRunning.value = false
        persistSession()
        AppLog.info("splits", "selection changed", mapOf("excluded" to updated.size.toString()))
    }
    val batteryLevelPercent = mutableIntStateOf(100)
    val batteryCharging = mutableStateOf(false)
    val powerSaveMode = mutableStateOf(false)
    val selectedFindings = mutableStateMapOf<String, Boolean>()
    private val settingsRepository: SettingsRepository by lazy {
        SettingsRepository(appContext)
    }
    /** Legacy SharedPreferences, read once for DataStore migration. */
    private val legacyPrefs: android.content.SharedPreferences by lazy {
        appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    }

    private fun persistSetting(block: suspend () -> Unit) {
        viewModelScope.launch { ignoringFailure { block() } }
    }

    /** Records a sealed error: UI message, structured log, diagnostics. */
    private fun setError(error: AppError) {
        lastError.value = error
        errorMessage.value = error.userMessage
        AppLog.error(
            "error", error.userMessage,
            mapOf("error" to (error::class.simpleName ?: "AppError"))
        )
    }


    // Session writes are serialised on one thread and generation-tagged,
    // so a queued write can never resurrect state a later reset/cancel
    // already superseded (the old parallel launches raced each other).
    private val sessionExecutor = java.util.concurrent.Executors.newSingleThreadExecutor()
    private val sessionDispatcher = sessionExecutor.asCoroutineDispatcher()
    private val sessionGeneration = java.util.concurrent.atomic.AtomicInteger(0)

    private var activeBundle: ApkBundle? = null
    private var activeSourceUri: String? = null
    private var pendingInstall: List<File> = emptyList()
    private var pendingReportExport: String? = null
    private var pendingApkExport: File? = null
    private var pendingKeystoreExport: ByteArray? = null
    private var installSessionCallback: PackageInstaller.SessionCallback? = null
    private var currentJob: Job? = null
    private var scanTickerJob: Job? = null
    private var scanStartedAtMs = 0L
    private var patchJob: Job? = null
    private var patchWorkId: java.util.UUID? = null

    /** Cancels the in-flight WorkManager patch (if any) alongside [patchJob]. */
    private fun cancelPatchWork() {
        patchWorkId?.let { WorkManager.getInstance(appContext).cancelWorkById(it) }
        patchWorkId = null
    }

    private var dryRunJob: Job? = null
    private var installedImportJob: Job? = null
    init {
        // Typed settings load asynchronously from DataStore (with a
        // one-time migration from the legacy SharedPreferences file).
        viewModelScope.launch {
            try {
                settingsRepository.migrateLegacyIfNeeded(legacyPrefs)
                // Continuous stream: every DataStore write re-applies, so
                // no manual mirror step is needed after toggles.
                settingsRepository.observe().collect { applySettingsSnapshot(it) }
            } catch (t: CancellationException) {
                throw t
            } catch (_: Throwable) {
                // Keep in-memory defaults; settings persist best-effort.
            }
        }

        viewModelScope.launch(Dispatchers.IO) {
            cacheSizeBytes.longValue = FileUtil.directorySizeBytes(appContext.cacheDir)
        }

        if (com.apkpatcher.patcher.KeystoreVault.hasStoredKeystore(appContext.filesDir)) {
            // Label is applied from the settings snapshot when it loads;
            // fall back to the file name until then.
            keystoreFileName.value = com.apkpatcher.patcher.KeystoreVault.LEGACY_FILE_NAME
        }
        keystoreActive.value = DeviceApkSigner.isImportedActive
        refreshKeystoreFingerprint()

        viewModelScope.launch {
            historyDao.observeRecent().collect { records ->
                historyState.clear()
                historyState.addAll(records)
                refreshUpdateWatch()
            }
        }
        viewModelScope.launch {
            historyDao.observeCount().collect { historyTotalCount.intValue = it }
        }

        restoreSession()
    }

    /** Applies a typed settings snapshot to the Compose state fields. */
    private fun applySettingsSnapshot(s: TypedSettings) {
        autoSelectAll.value = s.autoSelectAll
        spoofInstallSource.value = s.spoofInstallSource
        spoofSignature.value = s.spoofSignature
        installerTarget.value = s.installerTarget
        saveHistory.value = s.saveHistory
        learnPerPackage.value = s.learnPerPackage
        loadPackageMemoryFromJson(s.packageMemoryJson)
        confettiEnabled.value = s.confettiEnabled
        backgroundEffectState.value = try {
            BackgroundEffect.valueOf(s.backgroundEffect ?: BackgroundEffect.CONFETTI.name)
        } catch (_: Throwable) {
            BackgroundEffect.CONFETTI
        }
        particleSizeScale.floatValue = s.particleSizeScale
        particleGlowScale.floatValue = s.particleGlowScale
        batteryAwareParticles.value = s.batteryAwareParticles
        smoothMotion.value = s.smoothMotion
        onboardingSeen.value = s.onboardingSeen
        debuggableBackup.value = s.debuggableBackup
        ambientTouchModeState.value = try {
            AmbientTouchMode.valueOf(s.ambientTouchMode ?: AmbientTouchMode.GRAB.name)
        } catch (_: Throwable) {
            AmbientTouchMode.GRAB
        }
        hapticsEnabled.value = s.hapticsEnabled
        includeThirdParty.value = s.includeThirdParty
        themeModeState.value = try {
            ThemeMode.valueOf(s.themeMode ?: ThemeMode.CLASSIC.name)
        } catch (_: Throwable) {
            ThemeMode.CLASSIC
        }
        themeStyleState.value = try {
            ThemeStyle.valueOf(s.themeStyle ?: ThemeStyle.DARK.name)
        } catch (_: Throwable) {
            ThemeStyle.DARK
        }
        dynamicColorState.value = s.dynamicColor
        textSizePercentState.intValue = s.textSizePercent
        checkUpdatesOnLaunch.value = s.checkUpdatesOnLaunch
        userPresets.clear()
        AppJson.decodeOrNull<List<UserPreset>>(s.userPresetsJson)?.let { userPresets.addAll(it) }
        if (com.apkpatcher.patcher.KeystoreVault.hasStoredKeystore(appContext.filesDir)) {
            keystoreFileName.value = s.keystoreLabel
                ?: com.apkpatcher.patcher.KeystoreVault.LEGACY_FILE_NAME
        }
        if (s.checkUpdatesOnLaunch && !updateCheckLaunched) {
            // The settings Flow re-emits on every write; auto-check once.
            updateCheckLaunched = true
            checkForUpdates(manual = false)
        }
    }

    /**
     * Compares a history record's findings against the current scan
     * (or, with no current scan, against the previous record for the
     * same package) and publishes the diff for the dialog.
     */
    fun compareHistoryRecord(record: ScanRecord) {
        val recordFindings: List<AnalysisResult> =
            AppJson.decodeOrNull<List<AnalysisResult>>(record.findingsJson)
                ?.map {
                    it.copy(
                        steps = it.steps.orEmpty(),
                        evidence = it.evidence.orEmpty(),
                        scoreBreakdown = it.scoreBreakdown.orEmpty(),
                        callerSignatures = it.callerSignatures.orEmpty()
                    )
                } ?: emptyList()
        val current = results.toList()
        val (before, after, title) = if (current.isNotEmpty()) {
            Triple(
                recordFindings,
                current,
                "${record.appLabel ?: record.fileName} → current scan"
            )
        } else {
            val previous = historyState.firstOrNull {
                it.packageName == record.packageName && it.id != record.id
            }
            val previousFindings: List<AnalysisResult> = previous?.let {
                AppJson.decodeOrNull<List<AnalysisResult>>(it.findingsJson) ?: emptyList()
            } ?: emptyList()
            Triple(
                previousFindings,
                recordFindings,
                if (previous != null) "previous scan → ${record.appLabel ?: record.fileName}"
                else "${record.appLabel ?: record.fileName} (no comparison available)"
            )
        }
        val diff = com.apkpatcher.ui.diffFindings(before, after)
        scanDiff.value = diff
        scanDiffTitle.value = title
        AppLog.info(
            "scan-diff", "compared",
            mapOf("title" to title, "added" to diff.added.size.toString())
        )
    }

    fun dismissScanDiff() {
        scanDiff.value = null
        scanDiffTitle.value = null
    }

    /** Resets every setting to its default in state, DataStore and legacy prefs. */
    fun resetSettingsToDefaults() {
        applySettingsSnapshot(TypedSettings())
        legacyPrefs.edit { clear() }
        viewModelScope.launch {
            ignoringFailure { settingsRepository.clearAll() }
            ignoringFailure { settingsRepository.migrateLegacyIfNeeded(legacyPrefs) }
        }
        AppLog.info("settings", "reset to defaults")
    }

    fun onCheckUpdatesOnLaunchChange(enabled: Boolean) {
        checkUpdatesOnLaunch.value = enabled
        persistSetting { settingsRepository.set(SettingsKeys.CHECK_UPDATES_ON_LAUNCH, enabled) }
    }

    fun saveUserPreset(name: String, types: Set<AnalysisResult.Type>, recommendedOnly: Boolean) {
        val clean = name.trim().takeIf { it.isNotEmpty() } ?: return
        userPresets.removeAll { it.name.equals(clean, ignoreCase = true) }
        userPresets.add(
            UserPreset(clean, types.map { it.name }.sorted(), recommendedOnly)
        )
        persistUserPresets()
        AppLog.info("presets", "saved", mapOf("name" to clean))
    }

    fun deleteUserPreset(name: String) {
        userPresets.removeAll { it.name == name }
        persistUserPresets()
    }

    private fun persistUserPresets() {
        val json = AppJson.encode(userPresets.toList())
        persistSetting { settingsRepository.set(SettingsKeys.USER_PRESETS, json) }
    }

    /**
     * Checks GitHub for the latest ApkPatcher release and publishes
     * [availableUpdate] when newer than this build. Manual checks
     * report status text; launch checks stay silent on failure.
     */
    fun checkForUpdates(manual: Boolean) {
        if (updateCheckInFlight) return
        if (!manual && !checkUpdatesOnLaunch.value) return
        updateCheckInFlight = true
        updateCheckStatus.value = "Checking for updates…"
        viewModelScope.launch(Dispatchers.IO) {
            var connection: HttpURLConnection? = null
            try {
                connection = (URL(
                    "https://api.github.com/repos/Moh00700/ApkPatcher/releases/latest"
                ).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 8000
                    readTimeout = 8000
                    setRequestProperty("Accept", "application/vnd.github+json")
                    setRequestProperty("User-Agent", "ApkPatcher")
                }
                val body = connection.inputStream.use { stream ->
                    val out = ByteArrayOutputStream()
                    val buf = ByteArray(16 * 1024)
                    var total = 0L
                    while (true) {
                        val n = stream.read(buf)
                        if (n < 0) break
                        total += n
                        if (total > MAX_RELEASE_JSON_BYTES) {
                            throw IllegalStateException("Update response exceeded the safe read limit.")
                        }
                        out.write(buf, 0, n)
                    }
                    out.toString("UTF-8")
                }
                val update = parseLatestRelease(body, selfVersionString())
                withContext(Dispatchers.Main) {
                    availableUpdate.value = update
                    updateCheckStatus.value = update?.let { "Update available: v${it.version}" }
                        ?: "You're up to date (${selfVersionString()})"
                    AppLog.info(
                        "updates", "check finished",
                        mapOf("available" to (update != null).toString())
                    )
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    updateCheckStatus.value =
                        if (manual) "Update check failed: ${t.message ?: "network error"}"
                        else "Update check failed (offline?)"
                    AppLog.warn("updates", "check failed", mapOf("error" to (t.message ?: "?")))
                }
            } finally {
                runCatching { connection?.disconnect() }
                updateCheckInFlight = false
            }
        }
    }

    /** Recomputes update-watch alerts from history vs installed versions. */
    fun refreshUpdateWatch() {
        val records = historyState.toList()
        if (records.isEmpty()) {
            updateWatchAlerts.clear()
            return
        }
        val pm = appContext.packageManager
        val installed = records.mapNotNull { it.packageName }.distinct().mapNotNull { pkg ->
            try {
                val info = pm.getPackageInfo(pkg, 0)
                val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    info.longVersionCode
                } else {
                    @Suppress("DEPRECATION")
                    info.versionCode.toLong()
                }
                pkg to (code to info.versionName)
            } catch (_: Throwable) {
                null
            }
        }.toMap()
        val alerts = findAvailableUpdates(records, installed)
        updateWatchAlerts.clear()
        updateWatchAlerts.addAll(alerts)
    }

    // ---- Batch queue (scan + patch recommended gates, sequentially) ----

    fun enqueueBatch(uris: List<Uri>, autoRun: Boolean = false) {
        if (uris.isEmpty()) return
        uris.forEach { takePersistable(it) }
        viewModelScope.launch(Dispatchers.IO) {
            for (uri in uris) {
                val id = UUID.randomUUID().toString()
                val reject = FileUtil.rejectReason(uri, appContext)
                val file = if (reject == null) {
                    runCatching {
                        FileUtil.copyUriToCache(uri, appContext)
                    }.getOrNull()
                } else {
                    null
                }
                withContext(Dispatchers.Main) {
                    if (file != null) {
                        batchFiles[id] = file
                        batchItems.add(BatchItem(id, file.name))
                    } else {
                        batchItems.add(
                            BatchItem(
                                id,
                                uri.lastPathSegment?.substringAfterLast('/') ?: "file",
                                BatchItemStatus.FAILED,
                                reject ?: "Could not read file"
                            )
                        )
                    }
                }
            }
            AppLog.info("batch", "enqueued", mapOf("count" to uris.size.toString()))
            if (autoRun) {
                withContext(Dispatchers.Main) { runBatchQueue() }
            }
        }
    }

    fun removeBatchItem(id: String) {
        if (batchItems.firstOrNull { it.id == id }?.status == BatchItemStatus.RUNNING) return
        batchItems.removeAll { it.id == id }
        batchFiles.remove(id)?.delete()
    }

    fun clearBatchQueue() {
        if (batchRunning.value) return
        batchFiles.values.forEach { it.delete() }
        batchFiles.clear()
        batchItems.clear()
    }

    fun cancelBatchQueue() {
        batchJob?.cancel()
    }

    fun runBatchQueue() {
        if (batchRunning.value) return
        val queued = batchItems.filter { it.status == BatchItemStatus.QUEUED }
        if (queued.isEmpty()) return
        batchRunning.value = true
        batchJob = viewModelScope.launch(Dispatchers.IO) {
            try {
                for (item in queued) {
                    processBatchItem(item.id)
                }
            } finally {
                withContext(NonCancellable + Dispatchers.Main) { batchRunning.value = false }
            }
        }
    }

    private suspend fun setBatchItem(id: String, status: BatchItemStatus, detail: String?, outputPath: String? = null) {
        withContext(NonCancellable + Dispatchers.Main) {
            val index = batchItems.indexOfFirst { it.id == id }
            if (index >= 0) {
                batchItems[index] = batchItems[index].copy(
                    status = status, detail = detail, outputPath = outputPath
                )
            }
        }
    }

    private suspend fun processBatchItem(id: String) {
        val file = batchFiles[id] ?: return
        setBatchItem(id, BatchItemStatus.RUNNING, "Scanning…")
        val bundle = ApkContainer.open(file, appContext.cacheDir)
        try {
            val profile = AppProfiler.profile(bundle.allApks)
            val findings = mutableListOf<AnalysisResult>()
            ApkAnalyzer.scanBundle(bundle.allApks, includeThirdParty.value) { findings.add(it) }
            val recommended = findings.filter {
                isAutoPatchable(it, profile) && isRecommendedGate(it)
            }
            if (recommended.isEmpty()) {
                setBatchItem(id, BatchItemStatus.SKIPPED, "No recommended gates to patch")
                return
            }
            val outDir = File(
                appContext.getExternalFilesDir(null) ?: appContext.filesDir, "patched"
            ).apply { mkdirs() }
            val stem = file.nameWithoutExtension.ifBlank { "patched" }
            if (bundle.activeSplits.isEmpty()) {
                val out = File(
                    outDir,
                    ApkPatcher.patchedOutputName(stem, System.currentTimeMillis(), "apk")
                )
                val report = ApkPatcher.patch(
                    appContext, bundle.base, out, recommended, null, null, installerTarget.value,
                    spoofSignature = spoofSignature.value,
                    debuggableBackup = debuggableBackup.value
                ) { }
                setBatchItem(
                    id, BatchItemStatus.DONE,
                    "Patched ${report.applied.size} · skipped ${report.skipped.size}",
                    out.absolutePath
                )
            } else {
                val bundleReport = ApkPatcher.patchBundle(
                    appContext, bundle.base, bundle.activeSplits, outDir,
                    recommended, null, null, installerTarget.value,
                    spoofSignature = spoofSignature.value,
                    debuggableBackup = debuggableBackup.value, outputStem = stem
                ) { }
                setBatchItem(
                    id, BatchItemStatus.DONE,
                    "Patched ${bundleReport.report.applied.size} · " +
                        "skipped ${bundleReport.report.skipped.size}",
                    bundleReport.archive.absolutePath
                )
            }
            AppLog.info("batch", "item done", mapOf("file" to file.name))
        } catch (t: CancellationException) {
            setBatchItem(id, BatchItemStatus.QUEUED, "Cancelled")
            throw t
        } catch (t: Throwable) {
            setBatchItem(id, BatchItemStatus.FAILED, t.message ?: t.toString())
            AppLog.error("batch", "item failed", mapOf("file" to file.name, "error" to t.toString()))
        } finally {
            if (bundle.isContainer) {
                runCatching { bundle.workDir.deleteRecursively() }
            }
        }
    }

    private fun sessionFile(): File = File(appContext.filesDir, "session.json")

    /**
     * Writes the current session to disk so it survives the process being
     * killed in the background. Called after import/scan/patch complete
     * and from MainActivity.onStop. An empty session deletes the file.
     */
    fun persistSession() {
        val bundle = activeBundle
        if (bundle == null && results.isEmpty() && appInfoState.value == null &&
            patchedApk.value == null && !historyView.value
        ) {
            val gen = sessionGeneration.incrementAndGet()
            sessionScopeLaunch {
                if (sessionGeneration.get() == gen) runCatching { sessionFile().delete() }
            }
            return
        }
        // Copy mutable state on the caller (main) thread, then encode
        // and write on the session IO thread: persistSession is called
        // from onStop and patch completion, and encoding thousands of
        // findings inline used to jank (or worse) the UI thread.
        val info = appInfoState.value
        val profileCopy = profileState.value
        val resultsCopy = results.toList()
        val tamperCopy = tamperRisks.value
        val selectedCopy = selectedFindings.toMap()
        val reportCopy = patchReport.value
        val sourceUriCopy = activeSourceUri
        val targetNameCopy = targetName.value
        val hasScannedCopy = hasScanned.value
        val wasScanningCopy = isScanning.value
        val wasImportingCopy = isImporting.value
        val renameLabelCopy = renameLabel.value
        val packageIdCopy = packageId.value
        val patchedPathCopy = patchedApk.value?.absolutePath
        val pendingPathsCopy = pendingInstall.map { it.absolutePath }
        val scanElapsedCopy = scanElapsedMs.longValue
        val historyViewCopy = historyView.value
        val currentHistoryUriCopy = currentHistoryUri.value
        val excludedCopy = excludedSplitNames.value.toList()
        val generation = sessionGeneration.incrementAndGet()
        sessionScopeLaunch {
            val snapshot = SessionSnapshot(
                sourcePath = bundle?.source?.absolutePath,
                sourceUri = sourceUriCopy,
                targetName = targetNameCopy,
                appInfoJson = info?.let { AppJson.encode(it) },
                profileJson = profileCopy?.let { AppJson.encode(it) },
                findingsJson = AppJson.encode(resultsCopy),
                tamperJson = AppJson.encode(tamperCopy),
                iconPng = encodeAppIconBase64(info?.icon),
                selectedJson = AppJson.encode(selectedCopy),
                hasScanned = hasScannedCopy,
                wasScanning = wasScanningCopy,
                wasImporting = wasImportingCopy,
                renameLabel = renameLabelCopy,
                packageId = packageIdCopy,
                patchedPath = patchedPathCopy,
                pendingInstallPaths = pendingPathsCopy,
                reportJson = reportCopy?.let { AppJson.encode(it) },
                scanElapsedMs = scanElapsedCopy,
                historyView = historyViewCopy,
                currentHistoryUri = currentHistoryUriCopy,
                generation = generation,
                analyzerVersion = SESSION_ANALYZER_VERSION,
                excludedSplitNames = excludedCopy
            )
            val json = try {
                AppJson.encode(snapshot)
            } catch (_: Throwable) {
                return@sessionScopeLaunch
            }
            runCatching {
                // Atomic publish: write temp file, then rename over the old one.
                val tmp = File(appContext.filesDir, "session.json.tmp")
                tmp.writeText(json, Charsets.UTF_8)
                val target = sessionFile()
                if (!tmp.renameTo(target)) {
                    tmp.copyTo(target, overwrite = true)
                    tmp.delete()
                }
            }
        }
    }

    private fun sessionScopeLaunch(block: suspend () -> Unit) {
        viewModelScope.launch(sessionDispatcher) { block() }
    }

    /** Restores a snapshot taken before the process died, if one exists. */
    private fun restoreSession() {
        viewModelScope.launch(Dispatchers.IO) {
            val file = sessionFile()
            if (!file.isFile) return@launch
            val snap = try {
                AppJson.decodeOrNull<SessionSnapshot>(file.readText(Charsets.UTF_8))
            } catch (_: Throwable) {
                null
            } ?: return@launch
            if (snap.analyzerVersion != SESSION_ANALYZER_VERSION) {
                // Findings were produced by an older analyzer build; discard
                // the stale snapshot so the user rescans with current logic
                // instead of patching from outdated results.
                runCatching { file.delete() }
                return@launch
            }

            val findings: List<AnalysisResult> = try {
                snap.findingsJson?.let { AppJson.decodeOrNull<List<AnalysisResult>>(it) } ?: emptyList()
            } catch (_: Throwable) {
                emptyList()
            }
            val safeFindings = findings.map {
                it.copy(
                    steps = it.steps.orEmpty(),
                    evidence = it.evidence.orEmpty(),
                    scoreBreakdown = it.scoreBreakdown.orEmpty(),
                    callerSignatures = it.callerSignatures.orEmpty(),
                    className = it.className.orEmpty(),
                    classType = it.classType.orEmpty(),
                    methodSignature = it.methodSignature.orEmpty(),
                    returnType = it.returnType.orEmpty(),
                    location = it.location.orEmpty(),
                    method = it.method.orEmpty(),
                    description = it.description.orEmpty(),
                    patchHint = it.patchHint.orEmpty()
                )
            }
            val appInfo: AppInfo? = try {
                snap.appInfoJson?.let { AppJson.decodeOrNull<AppInfo>(it) }
            } catch (_: Throwable) {
                null
            }
            val profile: AppProfile? = try {
                snap.profileJson?.let { AppJson.decodeOrNull<AppProfile>(it) }
            } catch (_: Throwable) {
                null
            }
            val risks: List<TamperRisk> = try {
                snap.tamperJson?.let { AppJson.decodeOrNull<List<TamperRisk>>(it) } ?: emptyList()
            } catch (_: Throwable) {
                emptyList()
            }
            val selected: Map<String, Boolean> = try {
                snap.selectedJson?.let { AppJson.decodeOrNull<Map<String, Boolean>>(it) }
                    ?: emptyMap()
            } catch (_: Throwable) {
                emptyMap()
            }
            val report: ApkPatcher.PatchReport? = try {
                snap.reportJson?.let { AppJson.decodeOrNull<ApkPatcher.PatchReport>(it) }
            } catch (_: Throwable) {
                null
            }
            val sourceFile = snap.sourcePath?.let { File(it) }
                ?.takeIf { it.isFile && it.canRead() }
            val bundle = if (sourceFile != null) {
                runCatching { ApkContainer.open(sourceFile, appContext.cacheDir) }.getOrNull()
            } else {
                null
            }
            val patched = snap.patchedPath?.let { File(it) }?.takeIf { it.isFile }
            val pending = snap.pendingInstallPaths.orEmpty().map { File(it) }.filter { it.isFile }

            withContext(Dispatchers.Main) {
                // A fresh import/scan/patch may have started meanwhile; don't clobber it.
                if (currentJob != null || patchJob != null ||
                    isImporting.value || isScanning.value || isPatching.value ||
                    activeBundle != null || targetName.value != null ||
                    results.isNotEmpty() || appInfoState.value != null
                ) {
                    // A fresh import won the race; don't leave the extracted
                    // bundle behind in the cache.
                    if (bundle != null && bundle.isContainer) {
                        runCatching { bundle.workDir.deleteRecursively() }
                    }
                    return@withContext
                }
                if (bundle == null && findings.isEmpty() && appInfo == null &&
                    patched == null && !snap.historyView
                ) {
                    return@withContext
                }
                excludedSplitNames.value = snap.excludedSplitNames.toSet()
                activeBundle = bundle?.copy(excludedSplitNames = excludedSplitNames.value)
                activeSourceUri = snap.sourceUri
                targetName.value = snap.targetName
                profileState.value = profile
                appInfoState.value = appInfo?.copy(icon = decodeAppIcon(snap.iconPng))
                tamperRisks.value = risks
                results.clear()
                results.addAll(safeFindings)
                selectedFindings.clear()
                selectedFindings.putAll(selected)
                // Partial results stay visible (hasScanned) so the user can
                // see what was found; the banner below explains the rerun.
                hasScanned.value = snap.hasScanned || safeFindings.isNotEmpty()
                scanElapsedMs.longValue = snap.scanElapsedMs.coerceAtLeast(0L)
                scanPhase.value = ""
                historyView.value = snap.historyView && bundle == null
                canReloadHistory.value = historyView.value && !snap.currentHistoryUri.isNullOrBlank()
                currentHistoryUri.value = if (historyView.value) snap.currentHistoryUri else null
                renameLabel.value = snap.renameLabel.orEmpty()
                packageId.value = snap.packageId.orEmpty()
                if (patched != null) {
                    patchedApk.value = patched
                    pendingInstall = pending
                }
                if (report != null) {
                    patchReport.value = report
                }
                if (bundle == null && !snap.historyView && safeFindings.isNotEmpty()) {
                    errorMessage.value =
                        "The original file is no longer available (cache was cleared). " +
                            "Re-pick it to patch these findings."
                } else if (snap.wasScanning || snap.wasImporting) {
                    errorMessage.value =
                        "The app was closed during scanning. Results found so far are kept — " +
                            "tap Scan & analyze to run it again."
                }
            }
        }
    }

    // Activity launchers are registered in MainActivity (they must be) and
    // bound here so export operations can trigger them.
    private var exportReportLauncher: ((String) -> Unit)? = null
    private var exportApkLauncher: ((String) -> Unit)? = null
    private var exportKeystoreLauncher: ((String) -> Unit)? = null

    fun bindLaunchers(
        exportReport: (String) -> Unit,
        exportApk: (String) -> Unit,
        requestNotification: (() -> Unit)? = null,
        exportKeystore: ((String) -> Unit)? = null
    ) {
        exportReportLauncher = exportReport
        exportApkLauncher = exportApk
        notificationRequester = requestNotification
        exportKeystoreLauncher = exportKeystore
    }

    private var notificationRequester: (() -> Unit)? = null
    private var notificationAsked = false
    private var foregroundActive = false

    /** Starts/stops the keep-alive foreground service from current job flags. */
    private fun updateForegroundState() {
        val active = isImporting.value || isScanning.value || isPatching.value
        if (active) {
            if (foregroundActive) return
            maybeRequestNotificationPermission()
            ScanForegroundService.start(appContext)
            foregroundActive = true
        } else if (foregroundActive) {
            ScanForegroundService.stop(appContext)
            foregroundActive = false
        }
    }

    private fun maybeRequestNotificationPermission() {
        if (notificationAsked) return
        notificationAsked = true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            appContext.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) !=
            android.content.pm.PackageManager.PERMISSION_GRANTED
        ) {
            runCatching { notificationRequester?.invoke() }
        }
    }

    override fun onCleared() {
        if (foregroundActive) {
            ScanForegroundService.stop(appContext)
            foregroundActive = false
        }
        sessionExecutor.shutdownNow()
        super.onCleared()
    }

    /** Entry point from the APK picker launcher in MainActivity. */
    fun onApkPicked(uri: Uri?) {
        if (uri == null) return
        val reject = FileUtil.rejectReason(uri, appContext)
        if (reject != null) {
            errorMessage.value = reject
            return
        }
        runCatching {
            appContext.contentResolver.takePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION
            )
        }
        processUri(uri)
    }

    /** Entry point from the export-document launchers in MainActivity. */
    fun onExportReportResult(uri: Uri?) {
        val text = pendingReportExport
        pendingReportExport = null
        if (uri == null || text == null) return
        viewModelScope.launch(Dispatchers.IO) {
            val result = runCatching {
                appContext.contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(text.toByteArray(Charsets.UTF_8))
                } ?: error("Could not open the selected file")
            }
            withContext(Dispatchers.Main) {
                result.onSuccess {
                    Toast.makeText(appContext, "Patch report exported", Toast.LENGTH_SHORT).show()
                }.onFailure {
                    setError(AppError.ExportError(it.message ?: it.toString(), it.toString()))
                }
            }
        }
    }

    fun onExportApkResult(uri: Uri?) {
        val file = pendingApkExport
        pendingApkExport = null
        if (uri == null || file == null) return
        viewModelScope.launch(Dispatchers.IO) {
            val result = runCatching {
                appContext.contentResolver.openOutputStream(uri)?.use { out ->
                    file.inputStream().use { input -> input.copyTo(out) }
                } ?: error("Could not open the selected file")
            }
            withContext(Dispatchers.Main) {
                result.onSuccess {
                    Toast.makeText(appContext, "Saved ${file.name}", Toast.LENGTH_SHORT).show()
                }.onFailure {
                    setError(AppError.ExportError(it.message ?: it.toString(), it.toString()))
                }
            }
        }
    }

    /** Entry point from MainActivity's install-result BroadcastReceiver. */
    fun handleInstallResult(intent: Intent) {
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                @Suppress("DEPRECATION")
                val confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT) as? Intent
                if (confirm != null) {
                    appContext.startActivity(
                        confirm.apply { addFlags(Intent.FLAG_ACTIVITY_NEW_TASK) }
                    )
                }
            }
            PackageInstaller.STATUS_SUCCESS -> patchStatus.value = null
            else -> {
                val msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
                errorMessage.value = when (status) {
                    PackageInstaller.STATUS_FAILURE_INCOMPATIBLE,
                    PackageInstaller.STATUS_FAILURE_CONFLICT -> {
                        "Install failed: the installed app has a different signature. " +
                            "Patched APKs are signed with the ApkPatcher key, so uninstall " +
                            "the original (or previous patched) copy first, then install again. " +
                            "(${msg ?: "status $status"})"
                    }
                    else -> "Install failed: ${msg ?: "status $status"}"
                }
            }
        }
    }

    /**
     * Opens an APK handed over via "Open with" or the share sheet.
     * ACTION_SEND is the one-tap share target: import, scan, then
     * auto-patch the recommended gates when the scan lands.
     * ACTION_SEND_MULTIPLE enqueues a batch and runs it.
     */
    fun handleIncomingIntent(intent: Intent?) {
        if (intent == null) return
        when (intent.action) {
            Intent.ACTION_VIEW -> {
                val uri = intent.data ?: return
                takePersistable(uri)
                processUri(uri, unreadableMessage = "Could not open the shared file")
            }
            Intent.ACTION_SEND -> {
                val uri = IntentCompat.getParcelableExtra(
                    intent, Intent.EXTRA_STREAM, Uri::class.java
                ) ?: return
                takePersistable(uri)
                sharePatchPending = true
                AppLog.info("share", "one-tap patch received")
                processUri(
                    uri,
                    unreadableMessage = "Could not open the shared file",
                    autoScan = true
                )
            }
            Intent.ACTION_SEND_MULTIPLE -> {
                val uris = IntentCompat.getParcelableArrayListExtra(
                    intent, Intent.EXTRA_STREAM, Uri::class.java
                ) ?: return
                if (uris.isNotEmpty()) enqueueBatch(uris, autoRun = true)
            }
        }
    }

    fun clearError() {
        errorMessage.value = null
    }

    fun onThemeModeChange(mode: ThemeMode) {
        themeModeState.value = mode
        persistSetting { settingsRepository.set(SettingsKeys.THEME_MODE, mode.name) }
    }

    fun onThemeStyleChange(style: ThemeStyle) {
        themeStyleState.value = style
        persistSetting { settingsRepository.set(SettingsKeys.THEME_STYLE, style.name) }
    }

    fun onDynamicColorChange(enabled: Boolean) {
        dynamicColorState.value = enabled
        persistSetting { settingsRepository.set(SettingsKeys.DYNAMIC_COLOR, enabled) }
    }

    fun onTextSizePercentChange(percent: Int) {
        val clean = percent.coerceIn(80, 130)
        textSizePercentState.intValue = clean
        persistSetting { settingsRepository.set(SettingsKeys.TEXT_SIZE_PERCENT, clean) }
    }

    fun onAutoSelectAllChange(enabled: Boolean) {
        autoSelectAll.value = enabled
        persistSetting { settingsRepository.set(SettingsKeys.AUTO_SELECT, enabled) }
    }

    fun onInstallerTargetChange(target: String) {
        val clean = target.trim()
        if (clean.isEmpty()) return
        installerTarget.value = clean
        persistSetting { settingsRepository.set(SettingsKeys.INSTALLER_TARGET, clean) }
    }

    fun onSpoofInstallSourceChange(enabled: Boolean) {
        spoofInstallSource.value = enabled
        persistSetting { settingsRepository.set(SettingsKeys.SPOOF_INSTALL_SOURCE, enabled) }
    }

    fun onSpoofSignatureChange(enabled: Boolean) {
        spoofSignature.value = enabled
        persistSetting { settingsRepository.set(SettingsKeys.SPOOF_SIGNATURE, enabled) }
    }

    fun onDebuggableBackupChange(enabled: Boolean) {
        debuggableBackup.value = enabled
        persistSetting { settingsRepository.set(SettingsKeys.DEBUGGABLE_BACKUP, enabled) }
    }

    /**
     * Takes a persistable read grant where the picker allows it, so saved
     * history/session URIs stay readable after process death. Best-effort:
     * VIEW/SEND grants from other apps are often non-persistable, in which
     * case the copied cache file remains the fallback.
     */
    private fun takePersistable(uri: Uri) {
        runCatching {
            appContext.contentResolver.takePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION
            )
        }
    }

    private var mergeJob: Job? = null

    /**
     * Merges a picked .apks/.xapk bundle into one standalone signed APK and
     * surfaces it through the normal patched-APK/report state (Patch tab
     * install/share actions then apply to the merged file).
     */
    fun onMergeBundlePicked(uri: Uri?) {
        if (uri == null) return
        takePersistable(uri)
        mergeJob?.cancel()
        mergeJob = viewModelScope.launch(Dispatchers.IO) {
            val thisJob = coroutineContext[Job]
            var bundle: ApkBundle? = null
            try {
                isPatching.value = true
                patchStatus.value = "Merging bundle…"
                errorMessage.value = null
                val file = FileUtil.copyUriToCache(uri, appContext, job = thisJob)
                    ?: throw IllegalStateException("Could not read the selected bundle file")
                bundle = ApkContainer.open(file, appContext.cacheDir)
                if (!bundle.isContainer || bundle.splits.isEmpty()) {
                    throw IllegalStateException(
                        "This file is already a single APK — nothing to merge. " +
                            "Pick a .apks or .xapk bundle file."
                    )
                }
                val outDir = File(
                    appContext.getExternalFilesDir(null) ?: appContext.filesDir, "patched"
                ).apply { mkdirs() }
                val stem = file.nameWithoutExtension.ifBlank { "merged" }
                val out = File(
                    outDir,
                    ApkPatcher.patchedOutputName(
                        "$stem-merged", System.currentTimeMillis(), "apk"
                    )
                )
                val report = ApkPatcher.mergeBundle(
                    appContext, bundle.base, bundle.splits, out
                ) { msg ->
                    patchStatus.value = msg
                }
                withContext(Dispatchers.Main) {
                    if (mergeJob === thisJob) {
                        patchedApk.value = out
                        patchReport.value = enrichReport(report)
                        patchStatus.value = null
                    }
                }
            } catch (t: CancellationException) {
                throw t
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    if (mergeJob === thisJob) {
                        patchStatus.value = null
                        errorMessage.value = "Merge failed: ${t.message ?: t.toString()}"
                    }
                }
            } finally {
                if (bundle?.isContainer == true) {
                    bundle.workDir.deleteRecursively()
                }
                withContext(NonCancellable + Dispatchers.Main) {
                    if (mergeJob === thisJob) isPatching.value = false
                }
            }
        }
    }

    fun onSaveHistoryChange(enabled: Boolean) {
        saveHistory.value = enabled
        persistSetting { settingsRepository.set(SettingsKeys.SAVE_HISTORY, enabled) }
    }

    fun onLearnPerPackageChange(enabled: Boolean) {
        learnPerPackage.value = enabled
        persistSetting { settingsRepository.set(SettingsKeys.LEARN_PER_PACKAGE, enabled) }
    }

    fun clearPackageMemory() {
        packageMemory = mutableMapOf()
        learnedPackageCount.intValue = 0
        persistSetting { settingsRepository.remove(SettingsKeys.PACKAGE_MEMORY) }
    }

    private fun loadPackageMemoryFromJson(json: String?) {
        val parsed: Map<String, PackageMemoryEntry>? =
            AppJson.decodeOrNull<Map<String, PackageMemoryEntry>>(json)
        packageMemory = parsed?.toMutableMap() ?: mutableMapOf()
        learnedPackageCount.intValue =
            packageMemory.values.count { e -> e.applied.values.any { it > 0 } }
    }

    private fun persistPackageMemory() {
        persistSetting { settingsRepository.set(SettingsKeys.PACKAGE_MEMORY, AppJson.encode(packageMemory)) }
        learnedPackageCount.intValue =
            packageMemory.values.count { e -> e.applied.values.any { it > 0 } }
    }

    /**
     * Records applied/skipped signatures from a finished patch run into
     * the per-package memory (applied strings are "signature — detail",
     * bundle reports prefix a split tag, which is stripped). Only
     * signatures belonging to this run's findings are recorded.
     */
    private fun recordPackageMemory(
        appliedEntries: List<String>,
        skippedEntries: List<String>,
        knownSignatures: Set<String>,
        explicitlySkipped: Set<String>,
        findingsBySignature: Map<String, AnalysisResult> = emptyMap()
    ) {
        if (!learnPerPackage.value) return
        val pkg = appInfoState.value?.packageName?.takeIf { it.isNotBlank() } ?: return
        fun sigOf(entry: String): String? {
            val head = entry.substringBefore(" —").trim()
            val cand = head.substringAfterLast(": ").trim()
            return cand.takeIf { it in knownSignatures }
        }
        fun strategyOf(entry: String): String? {
            val detail = entry.substringAfter(" —", "").substringBefore(" ·").trim()
            return detail.takeIf { it.isNotBlank() && !it.contains(' ') }
        }
        val appliedPairs = appliedEntries.mapNotNull { e ->
            sigOf(e)?.let { it to strategyOf(e) }
        }
        val applied = appliedPairs.map { it.first }
        val skipped = skippedEntries.mapNotNull { sigOf(it) } + explicitlySkipped
        if (applied.isEmpty() && skipped.isEmpty()) return
        val entry = packageMemory.getOrPut(pkg) { PackageMemoryEntry() }
        PackageMemoryLogic.record(entry, applied, skipped)
        // Cross-version recipes keyed by class+method (params ignored).
        val version = appInfoState.value?.versionName
        for ((sig, strategy) in appliedPairs) {
            val finding = findingsBySignature[sig] ?: continue
            PackageMemoryLogic.recordRecipe(
                entry, finding.classType, finding.method, true, version, strategy
            )
        }
        for (sig in skipped) {
            val finding = findingsBySignature[sig] ?: continue
            PackageMemoryLogic.recordRecipe(
                entry, finding.classType, finding.method, false, version, null
            )
        }
        persistPackageMemory()
    }

    internal fun scanCacheDir(): File =
        File(appContext.filesDir, "scan-cache").apply { mkdirs() }



    fun onConfettiChange(enabled: Boolean) {
        confettiEnabled.value = enabled
        persistSetting { settingsRepository.set(SettingsKeys.CONFETTI, enabled) }
    }

    fun onBatteryAwareParticlesChange(enabled: Boolean) {
        batteryAwareParticles.value = enabled
        persistSetting { settingsRepository.set(SettingsKeys.BATTERY_AWARE_PARTICLES, enabled) }
    }

    fun onSmoothMotionChange(enabled: Boolean) {
        smoothMotion.value = enabled
        persistSetting { settingsRepository.set(SettingsKeys.SMOOTH_MOTION, enabled) }
    }

    fun onOnboardingSeenChange(seen: Boolean) {
        onboardingSeen.value = seen
        persistSetting { settingsRepository.set(SettingsKeys.ONBOARDING_SEEN, seen) }
    }

    fun onAmbientTouchModeChange(mode: AmbientTouchMode) {
        ambientTouchModeState.value = mode
        persistSetting { settingsRepository.set(SettingsKeys.AMBIENT_TOUCH_MODE, mode.name) }
    }

    fun onHapticsChange(enabled: Boolean) {
        hapticsEnabled.value = enabled
        persistSetting { settingsRepository.set(SettingsKeys.HAPTICS, enabled) }
    }

    /**
     * Refreshes the battery snapshot from the sticky battery intent and
     * PowerManager. Called on start and on system battery broadcasts.
     */
    fun refreshBatteryState() {
        val intent = try {
            appContext.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        } catch (_: Throwable) {
            null
        }
        val level = intent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = intent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100
        if (level >= 0 && scale > 0) {
            batteryLevelPercent.intValue = (level * 100 / scale).coerceIn(0, 100)
        }
        val status = intent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        batteryCharging.value = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL
        val powerManager =
            appContext.getSystemService(Context.POWER_SERVICE) as? PowerManager
        powerSaveMode.value = powerManager?.isPowerSaveMode == true
    }

    /** Sets the scan phase label and advances determinate progress monotonically. */
    private fun setScanPhase(phase: String) {
        scanPhase.value = phase
        if (phase.isNotEmpty()) {
            scanProgress.floatValue = ScanProgressLogic.forPhase(
                phase, scanProgress.floatValue
            )
        }
    }

    fun onBackgroundEffectChange(effect: BackgroundEffect) {
        backgroundEffectState.value = effect
        persistSetting { settingsRepository.set(SettingsKeys.BACKGROUND_EFFECT, effect.name) }
    }

    fun onParticleSizeChange(scale: Float) {
        val clean = scale.coerceIn(0.5f, 2f)
        particleSizeScale.floatValue = clean
        persistSetting { settingsRepository.set(SettingsKeys.PARTICLE_SIZE, clean) }
    }

    fun onParticleGlowChange(scale: Float) {
        val clean = scale.coerceIn(0f, 2f)
        particleGlowScale.floatValue = clean
        persistSetting { settingsRepository.set(SettingsKeys.PARTICLE_GLOW, clean) }
    }

    fun onIncludeThirdPartyChange(enabled: Boolean) {
        includeThirdParty.value = enabled
        persistSetting { settingsRepository.set(SettingsKeys.INCLUDE_THIRD_PARTY, enabled) }
    }

    fun refreshCacheSize() {
        viewModelScope.launch(Dispatchers.IO) {
            refreshKeystoreFingerprint()
            cacheSizeBytes.longValue = FileUtil.directorySizeBytes(appContext.cacheDir)
        }
    }

    /**
     * Manual cache clear from Settings. The active extracted bundle (if any)
     * lives in the cache, so it is invalidated along with loaded results;
     * saved history and settings are stored outside the cache and survive.
     */
    fun clearCache() {
        if (isImporting.value || isScanning.value || isPatching.value ||
            batchRunning.value || isDryRunning.value ||
            mergeJob?.isActive == true || installedImportJob?.isActive == true
        ) {
            errorMessage.value = "Wait for the current operation to finish, then clear the cache."
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            FileUtil.clearCacheContents(appContext.cacheDir)
            val size = FileUtil.directorySizeBytes(appContext.cacheDir)
            withContext(Dispatchers.Main) {
                cacheSizeBytes.longValue = size
                if (activeBundle != null) {
                    // The imported source copy and its extracted files just
                    // disappeared, so the loaded scan can no longer be patched
                    // or re-scanned. Clear its UI state too; patched outputs
                    // live in the external files dir and stay available.
                    activeBundle = null
                    activeSourceUri = null
                    targetName.value = null
                    appInfoState.value = null
                    profileState.value = null
                    tamperRisks.value = emptyList()
                    results.clear()
                    plans.value = emptyMap()
                    hasScanned.value = false
                    renameLabel.value = ""
                    packageId.value = ""
                    historyView.value = false
                    canReloadHistory.value = false
                    currentHistoryUri.value = null
                    errorMessage.value = null
                    scanKey.longValue++
                    selectedFindings.clear()
                    persistSession()
                }
            }
        }
    }

    /**
     * Copies a picked .p12/.pfx into private storage (filesDir/keystores, so
     * cache cleanup cannot delete it), wrapped with an Android-Keystore
     * AES-GCM key so the file at rest needs both this device and the
     * keystore password. Signing only happens after
     * [importKeystoreWithPassword] unlocks it in memory.
     */
    fun onKeystoreFilePicked(uri: Uri?) {
        if (uri != null) takePersistable(uri)
        if (uri == null) return
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val bytes = appContext.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    ?: error("Could not open the selected keystore file")
                val dest = com.apkpatcher.patcher.KeystoreVault.writeStoredPkcs12(
                    appContext.filesDir, bytes
                )
                val label = displayNameOf(uri) ?: dest.name
                withContext(Dispatchers.Main) {
                    pendingKeystoreFile = dest
                    keystoreFileName.value = label
                    persistSetting { settingsRepository.set(SettingsKeys.KEYSTORE_LABEL, label) }
                }
            } catch (t: CancellationException) {
                throw t
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    errorMessage.value = "Keystore import failed: ${t.message ?: t.toString()}"
                }
            }
        }
    }

    /** Unlocks the stored/picked PKCS12 with [password] as the active signer. */
    fun importKeystoreWithPassword(password: String) {
        val hasStored = pendingKeystoreFile?.isFile == true ||
            com.apkpatcher.patcher.KeystoreVault.hasStoredKeystore(appContext.filesDir)
        if (!hasStored) {
            errorMessage.value = "Pick a .p12/.pfx keystore file first."
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val (pkcs12Bytes, wasLegacy) =
                    com.apkpatcher.patcher.KeystoreVault.readStoredPkcs12(
                        appContext.filesDir, pendingKeystoreFile
                    )
                DeviceApkSigner.importPkcs12(pkcs12Bytes, password)
                if (wasLegacy) {
                    // One-time migration: replace the plaintext legacy file
                    // with the Keystore-wrapped copy.
                    runCatching {
                        com.apkpatcher.patcher.KeystoreVault.writeStoredPkcs12(
                            appContext.filesDir, pkcs12Bytes
                        )
                    }
                }
                withContext(Dispatchers.Main) {
                    keystoreActive.value = true
                    refreshKeystoreFingerprint()
                    errorMessage.value = null
                }
            } catch (t: CancellationException) {
                throw t
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    errorMessage.value = "Keystore unlock failed: ${t.message ?: t.toString()}"
                }
            }
        }
    }

    /**
     * Exports the currently unlocked imported/portable key as a fresh,
     * password-protected .p12 the user can back up anywhere. The built-in
     * Android-Keystore device key cannot be exported (by platform design);
     * import or generate a portable key to have a backupable identity.
     */
    fun exportKeystoreWithPassword(password: String) {
        if (!DeviceApkSigner.isImportedActive) {
            errorMessage.value = "Unlock an imported or portable keystore first."
            return
        }
        if (password.length < 8) {
            errorMessage.value = "Use at least 8 characters for the export password."
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                pendingKeystoreExport = DeviceApkSigner.exportImportedPkcs12(password)
                withContext(Dispatchers.Main) {
                    runCatching {
                        exportKeystoreLauncher?.invoke("apkpatcher-signing-key.p12")
                    }.onFailure {
                        pendingKeystoreExport = null
                        setError(AppError.ExportError(it.message ?: it.toString(), it.toString()))
                    }
                }
            } catch (t: CancellationException) {
                throw t
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    errorMessage.value = "Keystore export failed: ${t.message ?: t.toString()}"
                }
            }
        }
    }

    /** Writes the pending keystore export when the picker returns a URI. */
    fun onExportKeystoreResult(uri: Uri?) {
        val bytes = pendingKeystoreExport
        pendingKeystoreExport = null
        if (uri == null || bytes == null) return
        viewModelScope.launch(Dispatchers.IO) {
            val result = runCatching {
                appContext.contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(bytes)
                } ?: error("Could not open the selected file")
            }
            withContext(Dispatchers.Main) {
                result.onSuccess {
                    Toast.makeText(appContext, "Signing key exported — keep it safe", Toast.LENGTH_LONG).show()
                }.onFailure {
                    setError(AppError.ExportError(it.message ?: it.toString(), it.toString()))
                }
            }
        }
    }

    /**
     * Creates a fresh portable signing identity (software RSA key + self-
     * signed certificate in a password-protected .p12), stores it wrapped,
     * and activates it. Portable keys survive reinstalls because the user
     * can export/import the .p12; the built-in device key cannot be exported.
     */
    fun generatePortableKeystore(password: String) {
        if (password.length < 8) {
            errorMessage.value = "Use at least 8 characters for the new keystore password."
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val (alias, pkcs12Bytes) = DeviceApkSigner.createPortableKeystore(password)
                val dest = com.apkpatcher.patcher.KeystoreVault.writeStoredPkcs12(
                    appContext.filesDir, pkcs12Bytes
                )
                DeviceApkSigner.importPkcs12(pkcs12Bytes, password)
                val label = "Portable signing key"
                withContext(Dispatchers.Main) {
                    pendingKeystoreFile = dest
                    keystoreFileName.value = label
                    keystoreActive.value = true
                    refreshKeystoreFingerprint()
                    errorMessage.value = null
                    persistSetting { settingsRepository.set(SettingsKeys.KEYSTORE_LABEL, label) }
                    Toast.makeText(
                        appContext,
                        "Portable signing key created (alias $alias) — export a backup .p12",
                        Toast.LENGTH_LONG
                    ).show()
                }
            } catch (t: CancellationException) {
                throw t
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    errorMessage.value = "Portable key creation failed: ${t.message ?: t.toString()}"
                }
            }
        }
    }

    /** Stops using the imported keystore; signing falls back to the device key. */
    fun clearImportedKeystore() {
        DeviceApkSigner.clearImported()
        keystoreActive.value = false
        refreshKeystoreFingerprint()
    }

    private fun refreshKeystoreFingerprint() {
        keystoreFingerprint.value = DeviceApkSigner.activeCertificateFingerprintSha256()
    }

    private fun displayNameOf(uri: Uri): String? = try {
        appContext.contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) cursor.getString(idx) else null
                } else {
                    null
                }
            }
    } catch (_: Throwable) {
        null
    }

    fun deleteHistory(id: Long) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                historyDao.deleteById(id)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
                // Best-effort delete.
            }
        }
    }

    fun clearHistory() {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                historyDao.clear()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
                // Best-effort clear.
            }
        }
    }

    /** Loads launchable installed apps for the picker (label, package, APK size). */
    fun loadInstalledApps() {
        if (isLoadingInstalledApps.value) return
        isLoadingInstalledApps.value = true
        viewModelScope.launch(Dispatchers.IO) {
            val items = try {
                val pm = appContext.packageManager
                val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
                @Suppress("DEPRECATION")
                val resolved = pm.queryIntentActivities(intent, 0)
                val byPackage = LinkedHashMap<String, InstalledAppItem>()
                for (ri in resolved) {
                    val pkg = ri.activityInfo.packageName
                    if (byPackage.containsKey(pkg)) continue
                    val ai = try {
                        @Suppress("DEPRECATION")
                        pm.getApplicationInfo(pkg, 0)
                    } catch (_: Throwable) {
                        continue
                    }
                    val size = (ai.sourceDir?.let { File(it).length() } ?: 0L) +
                        (ai.splitSourceDirs?.sumOf { File(it).length() } ?: 0L)
                    byPackage[pkg] = InstalledAppItem(
                        label = ri.loadLabel(pm).toString(),
                        packageName = pkg,
                        sizeBytes = size
                    )
                }
                byPackage.values.sortedBy { it.label.lowercase() }
            } catch (_: Throwable) {
                emptyList()
            }
            withContext(Dispatchers.Main) {
                installedApps.clear()
                installedApps.addAll(items)
                isLoadingInstalledApps.value = false
            }
        }
    }

    /**
     * Imports an installed app by zipping its base/split APKs from their
     * installed locations into a temporary .apks bundle and feeding it
     * through the normal import path (container extraction included).
     */
    fun importInstalledApp(packageName: String) {
        if (isImporting.value || isScanning.value) return
        isLoadingInstalledApps.value = true
        val job = viewModelScope.launch(Dispatchers.IO) {
            val thisJob = coroutineContext[Job]
            try {
                val ai = appContext.packageManager.getApplicationInfo(packageName, 0)
                val sources = listOfNotNull(ai.sourceDir) + (ai.splitSourceDirs?.toList() ?: emptyList())
                if (sources.isEmpty()) throw IllegalStateException("Installed APK files not found for $packageName")
                val zipFile = File(appContext.cacheDir, "installed-${System.currentTimeMillis()}.apks")
                ZipOutputStream(java.io.FileOutputStream(zipFile)).use { zos ->
                    val usedNames = HashSet<String>()
                    sources.forEachIndexed { index, path ->
                        // Keep the installed file's real name (base.apk,
                        // split_config.arm64_v8a.apk, ...) instead of
                        // inventing split1.apk-style names.
                        val leaf = File(path).name
                            .replace(Regex("[^A-Za-z0-9._()-]"), "_")
                            .trim('.', ' ')
                            .ifBlank { if (index == 0) "base.apk" else "split_$index.apk" }
                        var entryName = leaf
                        var counter = 1
                        while (!usedNames.add(entryName)) {
                            entryName = leaf.removeSuffix(".apk") + "_${counter++}.apk"
                        }
                        zos.putNextEntry(ZipEntry(entryName))
                        File(path).inputStream().use { it.copyTo(zos) }
                        zos.closeEntry()
                    }
                }
                withContext(Dispatchers.Main) {
                    // A newer pick/import supersedes this one; don't hijack it.
                    if (installedImportJob === thisJob) {
                        isLoadingInstalledApps.value = false
                        processUri(Uri.fromFile(zipFile))
                    }
                }
            } catch (t: CancellationException) {
                throw t
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    if (installedImportJob === thisJob) {
                        isLoadingInstalledApps.value = false
                        errorMessage.value = t.message ?: t.toString()
                    }
                }
            }
        }
        installedImportJob = job
    }

    private fun processUri(
        uri: Uri,
        unreadableMessage: String = "Could not read the selected file",
        autoScan: Boolean = false
    ) {
        installedImportJob?.cancel()
        installedImportJob = null
        currentJob?.cancel()
        currentJob = null
        patchJob?.cancel()
        cancelPatchWork()
        patchJob = null
        batchJob?.cancel()
        batchJob = null
        batchRunning.value = false
        results.clear()
        patchedApk.value = null
        patchReport.value = null
        dryRunResult.value = null
        isDryRunning.value = false
        pendingInstall = emptyList()
        errorMessage.value = null
        profileState.value = null
        plans.value = emptyMap()
        appInfoState.value = null
        tamperRisks.value = emptyList()
        historyView.value = false
        canReloadHistory.value = false
        currentHistoryUri.value = null
        activeBundle = null
        activeSourceUri = null
        patchStatus.value = null
        targetName.value = null
        isImporting.value = false
        isScanning.value = false
        isPatching.value = false
        hasScanned.value = false
        renameLabel.value = ""
        packageId.value = ""
        scanKey.longValue++
        selectedFindings.clear()
        persistSession()

        val sourceUri = uri.toString()
        val shouldSaveHistory = saveHistory.value
        isImporting.value = true
        ScanForegroundService.setStatus("Loading app info…")
        updateForegroundState()

        val importJob = viewModelScope.launch(Dispatchers.IO) {
            val thisJob = coroutineContext[Job]
            try {
                FileUtil.cleanStaleCache(appContext.cacheDir)
                val file = FileUtil.copyUriToCache(uri, appContext, job = thisJob)
                    ?: throw IllegalStateException(unreadableMessage)
                withContext(Dispatchers.Main) {
                    if (currentJob === thisJob) targetName.value = file.name
                }

                val bundle = ApkContainer.open(file, appContext.cacheDir)
                val profile = AppProfiler.profile(bundle.allApks)
                val appInfo = AppInfoReader.read(
                    appContext,
                    bundle.base,
                    file,
                    bundle.splits.size
                )
                
                // Validate that the APK has essential components
                if (appInfo.packageName.isNullOrEmpty()) {
                    throw IllegalStateException(
                        "Invalid APK: Missing package name in manifest. " +
                        "The APK may be corrupted or not a valid Android application."
                    )
                }
                
                // Validate that the APK contains expected DEX files
                if (bundle.allApks.flatMap { ApkContainer.getDexFiles(it) }.isEmpty()) {
                    throw IllegalStateException(
                        "Invalid APK: No DEX files found. " +
                        "The APK may be corrupted or missing essential components."
                    )
                }
                
                val risks = detectTamper(listOf(bundle.base) + bundle.splits)
                Log.d(
                    "ApkPatcher",
                    "Imported ${bundle.base.name} (+${bundle.splits.size} splits), engine=${profile.engine}"
                )
                withContext(Dispatchers.Main) {
                    if (currentJob === thisJob) {
                        excludedSplitNames.value = emptySet()
                        activeBundle = bundle
                        activeSourceUri = sourceUri
                        profileState.value = profile
                        appInfoState.value = appInfo
                        tamperRisks.value = risks
                        isImporting.value = false
                        hasScanned.value = false
                        persistSession()
                        if (autoScan) {
                            beginScan(cancelPrevious = false, shouldSaveHistory = shouldSaveHistory)
                        }
                    }
                }
            } catch (t: CancellationException) {
                throw t
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    if (currentJob === thisJob) {
                        activeBundle = null
                        activeSourceUri = null
                        targetName.value = null
                        isImporting.value = false
                        errorMessage.value = t.message ?: t.toString()
                    }
                }
            } finally {
                withContext(NonCancellable + Dispatchers.Main) {
                    if (currentJob === thisJob) {
                        isImporting.value = false
                    }
                }
                updateForegroundState()
            }
        }
        currentJob = importJob
    }

    fun startScan() {
        beginScan(cancelPrevious = true, shouldSaveHistory = saveHistory.value)
    }

    private fun beginScan(cancelPrevious: Boolean, shouldSaveHistory: Boolean) {
        val bundle = activeBundle
        if (bundle == null) {
            errorMessage.value = 
                "Import an APK first, then tap Scan & analyze.\n\n" +
                "Tap the 'Choose APK or Bundle' button to select an APK file, " +
                "then tap 'Scan & analyze' to proceed."
            return
        }
        if (isImporting.value || isScanning.value) return
        if (cancelPrevious) {
            currentJob?.cancel()
            currentJob = null
        }
        patchJob?.cancel()
        cancelPatchWork()
        patchJob = null
        isPatching.value = false
        results.clear()
        plans.value = emptyMap()
        patchedApk.value = null
        patchReport.value = null
        dryRunResult.value = null
        isDryRunning.value = false
        pendingInstall = emptyList()
        patchStatus.value = null
        errorMessage.value = null
        isScanning.value = true
        hasScanned.value = false
        scanKey.longValue++
        selectedFindings.clear()
        scanStartedAtMs = System.currentTimeMillis()
        scanElapsedMs.longValue = 0L
        scanProgress.floatValue = 0f
        setScanPhase("Scanning code…")
        scanTickerJob?.cancel()
        scanTickerJob = viewModelScope.launch {
            while (true) {
                delay(250)
                scanElapsedMs.longValue = System.currentTimeMillis() - scanStartedAtMs
                // Memory watchdog: stop the scan gracefully under memory
                // pressure instead of being killed (partial findings are
                // already checkpointed via persistSession).
                val runtime = Runtime.getRuntime()
                val usedHeap = runtime.totalMemory() - runtime.freeMemory()
                val availInfo = ActivityManager.MemoryInfo()
                val activityManager =
                    appContext.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
                activityManager?.getMemoryInfo(availInfo)
                if (MemoryWatchdogLogic.shouldStop(
                        usedHeap, runtime.maxMemory(), availInfo.availMem
                    )
                ) {
                    memoryWatchdogTrips.intValue++
                    setError(AppError.MemoryPressureError)
                    AppLog.warn("watchdog", "scan stopped under memory pressure")
                    currentJob?.cancel()
                    break
                }
            }
        }
        ScanForegroundService.setStatus("Scanning app…")
        updateForegroundState()

        val appInfo = appInfoState.value
        val profile = profileState.value
        val risks = tamperRisks.value
        val sourceUri = activeSourceUri
        val engine = profile?.engine ?: AppProfile.Engine.ANDROID

        val scanJob = viewModelScope.launch(Dispatchers.IO) {
            val thisJob = coroutineContext[Job]
            try {
                Log.d(
                    "ApkPatcher",
                    "Scanning ${bundle.base.name} (+${bundle.splits.size} splits), engine=$engine"
                )
                AppLog.info(
                    "scan", "started",
                    mapOf("file" to bundle.base.name, "splits" to bundle.splits.size.toString())
                )
                // Incremental rescan cache: the exact same bundle with the
                // same options reuses the previous findings instead of
                // re-running every pass.
                val cacheKey = try {
                    ScanCacheKey.compute(
                        bundle.allApks, SESSION_ANALYZER_VERSION, includeThirdParty.value
                    )
                } catch (_: Throwable) {
                    null
                }
                val cachedFindings = cacheKey?.let { ScanCacheStore.load(scanCacheDir(), it) }
                val snapshot: List<AnalysisResult>
                if (cachedFindings != null) {
                    withContext(Dispatchers.Main) {
                        if (currentJob === thisJob) {
                            results.clear()
                            results.addAll(cachedFindings)
                        }
                    }
                    AppLog.info("scan-cache", "hit", mapOf("findings" to cachedFindings.size.toString()))
                    snapshot = cachedFindings
                } else {
                    analyzeDexBundle(bundle.allApks, thisJob)
                    persistSession()
                    if (currentJob !== thisJob || thisJob?.isActive != true) return@launch
                    // Auxiliary phases run in parallel: per-file PairIP and
                    // asset scans are mostly IO, native/engine scans read
                    // disjoint files, and every helper appends results on
                    // the Main thread, so ordering stays deterministic.
                    setScanPhase("Scanning assets…")
                    coroutineScope {
                        val jobs = mutableListOf<Deferred<Unit>>()
                        for (apk in bundle.allApks) {
                            jobs += async { analyzeAux(apk, thisJob, bundle.base) }
                            jobs += async { analyzeAssets(apk, thisJob) }
                        }
                        jobs += async { analyzeNativeResources(bundle.allApks, thisJob) }
                        jobs += async { analyzeTls(bundle.allApks, thisJob) }
                        jobs += async { analyzeAds(bundle.allApks, thisJob) }
                        jobs += async { analyzeEngine(bundle.allApks, engine, thisJob) }
                        jobs.awaitAll()
                    }
                    // Central dedup: native/engine/PairIP-dex phases append
                    // without their own seen-filter and run in parallel, so
                    // the same finding can land twice (e.g. a native string
                    // hit also reported by the engine scanner). Key includes
                    // source APK + asset/dex entry so legitimately identical
                    // tokens in different splits survive.
                    withContext(Dispatchers.Main) {
                        if (currentJob === thisJob) {
                            val deduped = results.distinctBy {
                                listOf(
                                    it.methodSignature,
                                    it.sourceApkName.orEmpty(),
                                    it.assetPath.orEmpty(),
                                    it.dexEntry
                                )
                            }
                            if (deduped.size != results.size) {
                                results.clear()
                                results.addAll(deduped)
                            }
                        }
                    }
                    persistSession()
                    if (currentJob !== thisJob || thisJob?.isActive != true) return@launch
                    val fresh = withContext(Dispatchers.Main) {
                        if (currentJob === thisJob) results.toList() else emptyList()
                    }
                    if (cacheKey != null) ScanCacheStore.save(scanCacheDir(), cacheKey, fresh)
                    snapshot = fresh
                }
                if (currentJob !== thisJob) return@launch
                AppLog.info(
                    "scan", "finished",
                    mapOf(
                        "findings" to snapshot.size.toString(),
                        "cacheHit" to (cachedFindings != null).toString()
                    )
                )
                setScanPhase("Preparing patch previews…")
                val planned = try {
                    ApkPatcher.plan(appContext, bundle.base, snapshot, bundle.activeSplits, installerTarget.value)
                } catch (t: CancellationException) {
                    throw t
                } catch (e: Throwable) {
                    Log.w("ApkPatcher", "Patch planning failed; previews unavailable", e)
                    emptyList()
                }
                withContext(Dispatchers.Main) {
                    if (currentJob === thisJob) {
                        plans.value = planned.associateBy { it.signature }
                        hasScanned.value = true
                        scanProgress.floatValue = 1f
                        persistSession()
                        // Share-target one-tap patch: apply the
                        // recommended gates now that the scan landed.
                        if (sharePatchPending) {
                            sharePatchPending = false
                            val recommended = results.filter {
                                isAutoPatchable(it, profileState.value) && isRecommendedGate(it)
                            }
                            if (recommended.isNotEmpty()) {
                                AppLog.info(
                                    "share", "auto-patching recommended gates",
                                    mapOf("count" to recommended.size.toString())
                                )
                                autoPatch(recommended, null, null, installerTarget.value)
                            } else {
                                AppLog.info("share", "no recommended gates to auto-patch")
                            }
                        }
                    }
                }

                if (shouldSaveHistory && currentJob === thisJob &&
                    thisJob?.isActive == true && appInfo != null
                ) {
                    val record = ScanRecord(
                        fileName = bundle.source.name,
                        appLabel = appInfo.label,
                        packageName = appInfo.packageName,
                        versionName = appInfo.versionName,
                        versionCode = appInfo.versionCode,
                        findingCount = snapshot.size,
                        patchableCount = snapshot.count { isAutoPatchable(it, profile) },
                        rootCount = snapshot.count { it.type == AnalysisResult.Type.ROOT_GATE },
                        appInfoJson = AppJson.encode(appInfo),
                        profileJson = AppJson.encode(profile),
                        findingsJson = AppJson.encode(snapshot),
                        tamperJson = AppJson.encode(risks),
                        sourceUri = sourceUri,
                        iconPng = encodeAppIconBase64(appInfo.icon)
                    )
                    try {
                        historyDao.insert(record)
                    } catch (_: Throwable) {
                        // History is best-effort; a storage failure must not fail the scan.
                    }
                }
            } catch (t: CancellationException) {
                throw t
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    if (currentJob === thisJob) {
                        setError(AppErrors.fromThrowable(t, AppErrors.Kind.SCAN))
                    }
                }
            } finally {
                withContext(NonCancellable + Dispatchers.Main) {
                    // Only the still-current scan may stop the shared ticker:
                    // a cancelled job's finally can run after the user has
                    // already started a new scan, and cancelling the shared
                    // ticker then would freeze the new scan's live timer.
                    if (currentJob === thisJob) {
                        scanTickerJob?.cancel()
                        scanTickerJob = null
                        if (thisJob?.isActive == true) {
                            scanElapsedMs.longValue =
                                System.currentTimeMillis() - scanStartedAtMs
                        }
                        scanPhase.value = ""
                        isScanning.value = false
                    }
                }
                updateForegroundState()
            }
        }
        currentJob = scanJob
    }

    fun cancelScan() {
        if (!isScanning.value) return
        scanTickerJob?.cancel()
        scanTickerJob = null
        scanElapsedMs.longValue = 0L
        scanPhase.value = ""
        currentJob?.cancel()
        currentJob = null
        isScanning.value = false
        hasScanned.value = false
        results.clear()
        plans.value = emptyMap()
        scanKey.longValue++
        selectedFindings.clear()
        persistSession()
        updateForegroundState()
    }

    private suspend fun detectTamper(apks: List<File>): List<TamperRisk> {
        // Bundle-aware: TamperDetector scans the base APK and every split
        // (native packer/cert libs often live only in ABI splits).
        val risks = try {
            TamperDetector.detect(apks)
        } catch (e: Throwable) {
            if (e is CancellationException) throw e
            // Tamper detection is advisory; never fail the scan.
            Log.w("ApkPatcher", "Tamper detection failed", e)
            emptyList()
        }
        return risks
            .sortedWith(compareBy<TamperRisk>({ it.severity.ordinal }, { it.kind.ordinal }, { it.location }))
            .take(12)
    }

    private suspend fun analyzeAssets(apk: File, job: Job?) {
        setScanPhase("Scanning assets…")
        try {
            val findings = AssetGateScanner.scan(apk)
            if (findings.isNotEmpty()) {
                withContext(Dispatchers.Main) {
                    if (currentJob === job) {
                        val seen = results.map { it.methodSignature }.toSet()
                        results.addAll(
                            findings.filter { it.methodSignature !in seen }.map { f ->
                                if (f.sourceApkName == null) f.copy(sourceApkName = apk.name) else f
                            }
                        )
                    }
                }
            }
        } catch (t: CancellationException) {
            throw t
        } catch (e: Throwable) {
            // Asset scanning is best-effort; never fail the dex scan.
            Log.w("ApkPatcher", "Asset scan failed for ${apk.name}", e)
        }
    }

    private suspend fun analyzeTls(apks: List<File>, job: Job?) {
        setScanPhase("Scanning TLS pinning…")
        try {
            val findings = com.apkpatcher.analyzer.TlsBypassScanner.scan(apks)
            if (findings.isNotEmpty()) {
                withContext(Dispatchers.Main) {
                    if (currentJob === job) {
                        val seen = results.map { it.methodSignature }.toSet()
                        results.addAll(findings.filter { it.methodSignature !in seen })
                    }
                }
            }
        } catch (t: CancellationException) {
            throw t
        } catch (e: Throwable) {
            // TLS scanning is best-effort; never fail the dex scan.
            Log.w("ApkPatcher", "TLS scan failed", e)
        }
    }

    private suspend fun analyzeAds(apks: List<File>, job: Job?) {
        setScanPhase("Scanning ad SDKs…")
        try {
            val findings = com.apkpatcher.analyzer.AdTrackerBypassScanner.scan(apks)
            if (findings.isNotEmpty()) {
                withContext(Dispatchers.Main) {
                    if (currentJob === job) {
                        val seen = results.map { it.methodSignature }.toSet()
                        results.addAll(findings.filter { it.methodSignature !in seen })
                    }
                }
            }
        } catch (t: CancellationException) {
            throw t
        } catch (e: Throwable) {
            // Ad/tracker scanning is best-effort; never fail the dex scan.
            Log.w("ApkPatcher", "Ad SDK scan failed", e)
        }
    }

    private suspend fun analyzeNativeResources(apks: List<File>, job: Job?) {
        setScanPhase("Scanning libraries & resources…")
        try {
            val findings = NativeResourceScanner.scan(apks)
            if (findings.isNotEmpty()) {
                withContext(Dispatchers.Main) {
                    if (currentJob === job) results.addAll(findings)
                }
            }
        } catch (t: CancellationException) {
            throw t
        } catch (e: Throwable) {
            // Native/resource scanning is best-effort; never fail the dex scan.
            Log.w("ApkPatcher", "Native/resource scan failed", e)
        }
    }

    private suspend fun analyzeEngine(
        apks: List<File>,
        engine: AppProfile.Engine,
        job: Job?
    ) {
        setScanPhase("Scanning engine files…")
        try {
            val findings = EngineWorkflowScanner.scan(apks, engine)
            if (findings.isNotEmpty()) {
                withContext(Dispatchers.Main) {
                    if (currentJob === job) results.addAll(findings)
                }
            }
        } catch (t: CancellationException) {
            throw t
        } catch (e: Throwable) {
            // Engine-specific scanning is best-effort; never fail the dex scan.
            Log.w("ApkPatcher", "Engine scan failed ($engine)", e)
        }
    }

    /**
     * Bundle-aware dex scan: candidates and caller edges pooled across
     * base + splits so cross-APK caller-side patching is detected.
     */
    private suspend fun analyzeDexBundle(apks: List<File>, job: Job?) {
        setScanPhase("Scanning code…")
        try {
            ApkAnalyzer.scanBundle(
                apks, includeThirdParty.value,
                onProgress = { phase -> if (currentJob === job) setScanPhase(phase) }
            ) { result ->
                viewModelScope.launch(Dispatchers.Main) {
                    if (currentJob === job) {
                        if (results.none { it.methodSignature == result.methodSignature }) {
                            // Per-package learning: nudge confidence and
                            // pre-check state from earlier applied/skipped
                            // outcomes for this exact package + signature.
                            val learned = if (learnPerPackage.value) {
                                val pkg = appInfoState.value?.packageName
                                if (!pkg.isNullOrBlank()) {
                                    PackageMemoryLogic.applyTo(result, packageMemory[pkg])
                                } else {
                                    result
                                }
                            } else {
                                result
                            }
                            results.add(learned)
                            // Checkpoint partial results so a process kill
                            // mid-scan keeps findings found so far.
                            if (results.size % 25 == 0) persistSession()
                        }
                        ScanForegroundService.setStatus("Scanning… ${results.size} finding(s) so far")
                    }
                }
            }
        } catch (t: CancellationException) {
            throw t
        } catch (t: Throwable) {
            withContext(Dispatchers.Main) {
                if (currentJob === job) {
                    errorMessage.value = t.message ?: t.toString()
                }
            }
        }
    }

    private suspend fun analyzeAux(apk: File, job: Job?, manifestApk: File = apk) {
        setScanPhase("Checking protection…")
        try {
            PairIpDisabler.scan(apk) { result ->
                viewModelScope.launch(Dispatchers.Main) {
                    if (currentJob === job) {
                        results.add(result)
                        ScanForegroundService.setStatus("Scanning… ${results.size} finding(s) so far")
                    }
                }
            }
            val nativeFindings = PairIpNativePatcher.scan(apk, manifestApk)
            if (nativeFindings.isNotEmpty()) {
                withContext(Dispatchers.Main) {
                    if (currentJob === job) {
                        val seen = results.map { it.methodSignature }.toSet()
                        results.addAll(nativeFindings.filter { it.methodSignature !in seen })
                    }
                }
            }
        } catch (t: CancellationException) {
            throw t
        } catch (t: Throwable) {
            withContext(Dispatchers.Main) {
                if (currentJob === job) {
                    errorMessage.value = t.message ?: t.toString()
                }
            }
        }
    }

    /**
     * Returns the confirmation text when patching [selected] would strip
     * PairIP manifest components while strong signature/integrity tamper
     * risks are present; null when no confirmation is needed.
     */
    private fun pairIpStripConfirmation(
        selected: List<AnalysisResult>,
        baseApk: File
    ): String? {
        val hasPairIp = selected.any {
            it.type == AnalysisResult.Type.PAIRIP_GUARD ||
                it.type == AnalysisResult.Type.PAIRIP_NATIVE
        }
        if (!hasPairIp) return null
        val strongRisks = tamperRisks.value.filter {
            it.severity == TamperRisk.Severity.HIGH &&
                (it.kind == TamperRisk.Kind.SIGNATURE_CHECK ||
                    it.kind == TamperRisk.Kind.PLAY_INTEGRITY)
        }
        if (strongRisks.isEmpty()) return null
        val removed = ApkPatcher.pairIpStripPreview(baseApk) ?: return null
        val first = strongRisks.first()
        val kindLabel = if (first.kind == TamperRisk.Kind.SIGNATURE_CHECK) {
            "signature"
        } else {
            "integrity"
        }
        return "This patch will also remove PairIP manifest component(s): $removed. " +
            "${strongRisks.size} strong $kindLabel check(s) were detected " +
            "(e.g. \"${first.title}\"). If the app relies on those components, " +
            "the patched app may fail to launch. Patch anyway?"
    }

    /** Confirmed at the PairIP stripping dialog: run the held patch. */
    fun confirmPairIpStripPatch() {
        val selected = pendingStripSelected
        val rename = pendingStripRename
        val pkg = pendingStripPackage
        val installer = pendingStripInstaller
        pendingStripSelected = null
        pendingStripRename = null
        pendingStripPackage = null
        pendingStripInstaller = null
        pairIpStripWarning.value = null
        if (selected == null || installer == null) return
        autoPatch(selected, rename, pkg, installer, stripConfirmed = true)
    }

    /** Dismissed at the PairIP stripping dialog: drop the held patch. */
    fun dismissPairIpStripPatch() {
        pendingStripSelected = null
        pendingStripRename = null
        pendingStripPackage = null
        pendingStripInstaller = null
        pairIpStripWarning.value = null
    }

    fun autoPatch(
        selected: List<AnalysisResult>,
        renameTo: String?,
        newPackage: String?,
        installerTargetValue: String,
        stripConfirmed: Boolean = false
    ) {
        val bundle = activeBundle ?: run {
            errorMessage.value = "Source file is no longer available. Re-pick the app to patch."
            return
        }
        if (isPatching.value) return
        val newLabel = renameTo?.trim()?.takeIf { it.isNotEmpty() }
        val currentPackage = appInfoState.value?.packageName
        val pkg = newPackage?.trim()?.takeIf { it.isNotEmpty() && it != currentPackage }
        if (pkg != null) {
            val reason = ManifestRenamer.packageNameError(pkg)
            if (reason != null) {
                errorMessage.value = reason
                return
            }
        }
        if (selected.isEmpty() && newLabel == null && pkg == null) return

        // PairIP guard: when a PairIP finding is selected AND the scan found
        // strong (HIGH) signature/integrity tamper risks AND patching would
        // actually strip PairIP manifest components, require an explicit
        // second confirmation first — those checks may depend on the
        // components being removed. Dry-run decides; legacy-dex and
        // VM-encryption builds never reach the dialog (nothing stripped).
        if (!stripConfirmed) {
            val warning = pairIpStripConfirmation(selected, bundle.base)
            if (warning != null) {
                pendingStripSelected = selected
                pendingStripRename = renameTo
                pendingStripPackage = newPackage
                pendingStripInstaller = installerTargetValue
                pairIpStripWarning.value = warning
                return
            }
        }

        val findings = selected
        // Explicitly unticked findings count as skipped outcomes for
        // per-package learning.
        val resultSigs = results.map { it.methodSignature }.toSet()
        val explicitlySkipped = selectedFindings.entries
            .filter { !it.value && it.key in resultSigs }
            .map { it.key }
            .toSet()
        val knownSigs = findings.map { it.methodSignature }.toSet()
        isPatching.value = true
        patchStatus.value = "Preparing…"
        ScanForegroundService.setStatus("Preparing patch…")
        updateForegroundState()
        patchedApk.value = null
        patchReport.value = null
        dryRunResult.value = null
        isDryRunning.value = false
        pendingInstall = emptyList()
        errorMessage.value = null
        patchJob?.cancel()
        cancelPatchWork()

        // Patching runs as WorkManager work: inputs are plain paths/flags
        // plus a findings JSON file, so the job survives process death and
        // finishes (or retries) without any UI-scoped state. This coroutine
        // only mirrors progress/results into UI state.
        val findingsFile = File(
            appContext.filesDir, "work-inputs/${java.util.UUID.randomUUID()}.json"
        ).apply { parentFile?.mkdirs() }
        findingsFile.writeText(AppJson.encode(findings))
        val workRequest = OneTimeWorkRequestBuilder<PatchWorker>()
            .setInputData(
                workDataOf(
                    PatchWorker.KEY_BASE to bundle.base.absolutePath,
                    PatchWorker.KEY_FINDINGS_JSON to findingsFile.absolutePath,
                    PatchWorker.KEY_SPLITS to bundle.activeSplits.joinToString(File.pathSeparator) { it.absolutePath },
                    PatchWorker.KEY_RENAME to (newLabel ?: ""),
                    PatchWorker.KEY_PACKAGE to (pkg ?: ""),
                    PatchWorker.KEY_INSTALLER to installerTargetValue,
                    PatchWorker.KEY_SPOOF to spoofSignature.value,
                    PatchWorker.KEY_DEBUGGABLE to debuggableBackup.value,
                    PatchWorker.KEY_STEM to outputStem()
                )
            )
            .build()
        val workId = workRequest.id
        patchWorkId = workId
        WorkManager.getInstance(appContext).enqueue(workRequest)

        patchJob = viewModelScope.launch {
            val thisJob = coroutineContext[Job]
            try {
                val workManager = WorkManager.getInstance(appContext)
                var finished: WorkInfo? = null
                while (patchJob === thisJob && patchWorkId == workId) {
                    val info = withContext(Dispatchers.IO) {
                        workManager.getWorkInfoById(workId).get()
                    }
                    if (info != null) {
                        if (info.state == WorkInfo.State.RUNNING) {
                            info.progress.getString(PatchWorker.KEY_PROGRESS)?.let { msg ->
                                patchStatus.value = msg
                                ScanForegroundService.setStatus(msg)
                            }
                        }
                        if (info.state.isFinished) {
                            finished = info
                            break
                        }
                    }
                    delay(350)
                }
                val finishedInfo = finished
                if (finishedInfo != null && patchJob === thisJob && patchWorkId == workId) {
                    when (finishedInfo.state) {
                        WorkInfo.State.SUCCEEDED -> {
                            val resultPath = finishedInfo.outputData.getString(
                                PatchWorker.KEY_RESULT_PATH
                            )
                            val resultFile = resultPath?.let { File(it) }
                            val result = resultFile?.let {
                                AppJson.decodeOrNull<WorkerPatchResult>(it.readText())
                            }
                            resultFile?.delete()
                            if (result != null) {
                                pendingInstall = result.installPaths.map { File(it) }
                                patchedApk.value = File(result.archivePath)
                                patchReport.value = enrichReport(result.report)
                                patchStatus.value = null
                                patchCelebrationSignal.intValue++
                                AppLog.info(
                                    "patch", "completed",
                                    mapOf(
                                        "applied" to result.report.applied.size.toString(),
                                        "skipped" to result.report.skipped.size.toString()
                                    )
                                )
                                recordPackageMemory(
                                    result.report.applied, result.report.skipped,
                                    knownSigs, explicitlySkipped,
                                    findings.associateBy { it.methodSignature }
                                )
                                persistSession()
                            } else {
                                setError(
                                    AppErrors.fromThrowable(
                                        IllegalStateException(
                                            "Patch worker finished without a result"
                                        ),
                                        AppErrors.Kind.PATCH
                                    )
                                )
                                patchStatus.value = null
                            }
                        }
                        WorkInfo.State.FAILED -> {
                            setError(
                                AppErrors.fromThrowable(
                                    IllegalStateException(
                                        finishedInfo.outputData.getString(PatchWorker.KEY_ERROR)
                                            ?: "Patch failed"
                                    ),
                                    AppErrors.Kind.PATCH
                                )
                            )
                            patchStatus.value = null
                        }
                        else -> {
                            // Cancelled (reset/new scan): nothing to surface.
                            patchStatus.value = null
                        }
                    }
                }
            } catch (t: CancellationException) {
                throw t
            } catch (t: Throwable) {
                withContext(NonCancellable + Dispatchers.Main) {
                    if (patchJob === thisJob) {
                        setError(AppErrors.fromThrowable(t, AppErrors.Kind.PATCH))
                        patchStatus.value = null
                    }
                }
            } finally {
                findingsFile.delete()
                withContext(NonCancellable + Dispatchers.Main) {
                    if (patchJob === thisJob && patchWorkId == workId) {
                        isPatching.value = false
                        patchWorkId = null
                    }
                }
                updateForegroundState()
            }
        }
    }

    /**
     * "Test Patch (Dry Run)": runs the full patch pipeline in a throwaway
     * temp directory and reports what would be applied/skipped plus dex
     * verifier lines — without writing an output APK, re-signing, or
     * touching the user's output folder. Results land in [dryRunResult];
     * [isDryRunning] gates the UI while the job runs.
     */
    fun dryRun(
        selected: List<AnalysisResult>,
        renameTo: String?,
        newPackage: String?,
        installerTargetValue: String
    ) {
        val bundle = activeBundle ?: run {
            errorMessage.value = "Source file is no longer available. Re-pick the app to test."
            return
        }
        if (isDryRunning.value || isPatching.value) return
        val newLabel = renameTo?.trim()?.takeIf { it.isNotEmpty() }
        val currentPackage = appInfoState.value?.packageName
        val pkg = newPackage?.trim()?.takeIf { it.isNotEmpty() && it != currentPackage }
        if (pkg != null) {
            val reason = ManifestRenamer.packageNameError(pkg)
            if (reason != null) {
                errorMessage.value = reason
                return
            }
        }
        if (selected.isEmpty() && newLabel == null && pkg == null) {
            errorMessage.value = "Nothing to test — tick at least one gate or set a rename/new ID."
            return
        }

        dryRunJob?.cancel()
        dryRunResult.value = null
        errorMessage.value = null
        isDryRunning.value = true
        patchStatus.value = "Testing patch (dry run)…"
        ScanForegroundService.setStatus("Testing patch (dry run)…")
        updateForegroundState()

        dryRunJob = viewModelScope.launch(Dispatchers.IO) {
            val thisJob = coroutineContext[Job]
            try {
                val result = ApkPatcher.dryRunPatch(
                    appContext,
                    bundle.base,
                    bundle.activeSplits,
                    selected,
                    newLabel,
                    pkg,
                    installerTarget = installerTargetValue,
                    spoofSignature = spoofSignature.value,
                    debuggableBackup = debuggableBackup.value,
                    onProgress = { msg ->
                        viewModelScope.launch(Dispatchers.Main) {
                            if (dryRunJob === thisJob) {
                                patchStatus.value = msg
                                ScanForegroundService.setStatus(msg)
                            }
                        }
                    }
                )
                withContext(Dispatchers.Main) {
                    if (dryRunJob === thisJob) {
                        dryRunResult.value = result
                        AppLog.info(
                            "dryRun",
                            if (result.success) "passed" else "failed",
                            mapOf(
                                "applied" to result.applied.size.toString(),
                                "skipped" to result.skipped.size.toString(),
                                "failures" to result.failures.size.toString()
                            )
                        )
                    }
                }
            } catch (t: CancellationException) {
                throw t
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    if (dryRunJob === thisJob) {
                        setError(AppErrors.fromThrowable(t, AppErrors.Kind.PATCH))
                        dryRunResult.value = null
                    }
                }
            } finally {
                withContext(NonCancellable + Dispatchers.Main) {
                    if (dryRunJob === thisJob) {
                        isDryRunning.value = false
                        patchStatus.value = null
                    }
                }
                updateForegroundState()
            }
        }
    }

    private fun enrichReport(report: ApkPatcher.PatchReport): ApkPatcher.PatchReport {
        val info = appInfoState.value
        val profile = profileState.value
        // Post-patch warning: re-signing changes the signature, so any
        // signature/tamper check found during the scan can now fail.
        val sigChecks = tamperRisks.value.count {
            it.kind == TamperRisk.Kind.SIGNATURE_CHECK
        }
        val extra = if (sigChecks > 0) {
            listOf(
                "warning: $sigChecks signature/tamper check(s) detected — the patched APK is " +
                    "re-signed, so these checks may fail at runtime"
            )
        } else {
            emptyList()
        }
        return report.copy(
            appLabel = info?.label.orEmpty(),
            packageName = info?.packageName.orEmpty(),
            versionName = info?.versionName.orEmpty(),
            engine = profile?.label.orEmpty(),
            sourceName = targetName.value.orEmpty(),
            verification = report.verification + extra,
            createdAt = System.currentTimeMillis()
        )
    }

    /**
     * Stem for the patched output file name: the picked file's own stem
     * (`_2c254d19` from `_2c254d19.xapk`) so outputs keep the input name,
     * falling back to the package-based stem for installed-app imports
     * (whose temp bundle is named `installed-<ts>.apks`).
     */
    private fun outputStem(): String {
        val sourceName = activeBundle?.source?.name
        val fromSource = sourceName
            ?.substringBeforeLast('.')
            ?.trim()
            ?.takeIf { it.isNotBlank() && !it.startsWith("installed-") }
        return fromSource ?: safeFileStem()
    }

    private fun safeFileStem(): String {
        val info = appInfoState.value
        val raw = info?.packageName?.takeIf { it.isNotBlank() }
            ?: info?.label?.takeIf { it.isNotBlank() }
            ?: targetName.value?.substringBeforeLast('.')?.takeIf { it.isNotBlank() }
            ?: "app"
        return raw.replace(Regex("[^A-Za-z0-9._-]+"), "-").trim('-', '.', '_').ifBlank { "app" }
    }

    private fun reportFileName(extension: String = "txt"): String {
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        return "patch-report-${safeFileStem()}-$stamp.$extension"
    }

    fun exportPatchReport() {
        val report = patchReport.value
        if (report == null) {
            errorMessage.value = "Patch the app first to create a report."
            return
        }
        pendingReportExport = report.toText()
        runCatching { exportReportLauncher?.invoke(reportFileName()) }
            .onFailure {
                pendingReportExport = null
                setError(AppError.ExportError(it.message ?: it.toString(), it.toString()))
            }
    }

    fun buildDiagnostics(redact: Boolean = true): String = DiagnosticsBuilder.build(this, redact)

    fun exportDiagnostics(redact: Boolean = true) {
        pendingReportExport = buildDiagnostics(redact)
        runCatching { exportReportLauncher?.invoke(diagnosticsFileName()) }
            .onFailure {
                pendingReportExport = null
                setError(AppError.ExportError(it.message ?: it.toString(), it.toString()))
            }
    }

    private fun diagnosticsFileName(): String {
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        return "apkpatcher-diagnostics-$stamp.txt"
    }

    /**
     * Plain-text diagnostics bundle for bug reports: app/device versions,
     * settings snapshot, current scan statistics, learned-memory counts
     * and the last patch report. No keystore material or file contents.
     */

    fun exportPatchReportJson() {
        val report = patchReport.value
        if (report == null) {
            errorMessage.value = "Patch the app first to create a report."
            return
        }
        pendingReportExport = report.toJson()
        runCatching { exportReportLauncher?.invoke(reportFileName("json")) }
            .onFailure {
                pendingReportExport = null
                setError(AppError.ExportError(it.message ?: it.toString(), it.toString()))
            }
    }

    fun sharePatchReport() {
        val report = patchReport.value
        if (report == null) {
            errorMessage.value = "Patch the app first to create a report."
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val result = runCatching {
                val dir = File(appContext.cacheDir, "reports").apply { mkdirs() }
                val file = File(dir, reportFileName())
                file.writeText(report.toText(), Charsets.UTF_8)
                FileProvider.getUriForFile(appContext, "${appContext.packageName}.fileprovider", file)
            }
            withContext(Dispatchers.Main) {
                result.onSuccess { uri ->
                    val text = report.toText()
                    val send = Intent(Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(Intent.EXTRA_STREAM, uri)
                        putExtra(Intent.EXTRA_SUBJECT, "ApkPatcher patch report")
                        putExtra(Intent.EXTRA_TEXT, text)
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        clipData = ClipData.newRawUri("patch-report.txt", uri)
                    }
                    runCatching { appContext.startActivity(Intent.createChooser(send, "Share patch report").apply { addFlags(Intent.FLAG_ACTIVITY_NEW_TASK) }) }
                        .onFailure { errorMessage.value = "Share failed: ${it.message ?: it.toString()}" }
                }.onFailure {
                    errorMessage.value = "Share failed: ${it.message ?: it.toString()}"
                }
            }
        }
    }

    fun sharePatchedApk() {
        val file = patchedApk.value
        if (file == null || !file.isFile) {
            errorMessage.value = "Patched output is missing. Patch the app again."
            return
        }
        val mime = when {
            file.name.endsWith(".apk", ignoreCase = true) -> "application/vnd.android.package-archive"
            file.name.endsWith(".apks", ignoreCase = true) -> "application/zip"
            else -> "application/octet-stream"
        }
        runCatching {
            val uri = FileProvider.getUriForFile(appContext, "${appContext.packageName}.fileprovider", file)
            val send = Intent(Intent.ACTION_SEND).apply {
                type = mime
                putExtra(Intent.EXTRA_STREAM, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                clipData = ClipData.newRawUri(file.name, uri)
            }
            appContext.startActivity(Intent.createChooser(send, "Share patched APK").apply { addFlags(Intent.FLAG_ACTIVITY_NEW_TASK) })
        }.onFailure {
            errorMessage.value = "Share failed: ${it.message ?: it.toString()}"
        }
    }

    fun exportPatchedApk() {
        val file = patchedApk.value
        if (file == null || !file.isFile) {
            errorMessage.value = "Patched output is missing. Patch the app again."
            return
        }
        pendingApkExport = file
        runCatching { exportApkLauncher?.invoke(file.name) }
            .onFailure {
                pendingApkExport = null
                setError(AppError.ExportError(it.message ?: it.toString(), it.toString()))
            }
    }

    private fun canInstallPackages(): Boolean =
        appContext.packageManager.canRequestPackageInstalls()

    fun requestInstallPermission() {
        runCatching {
            appContext.startActivity(
                Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    "package:${appContext.packageName}".toUri()
                ).apply { addFlags(Intent.FLAG_ACTIVITY_NEW_TASK) }
            )
        }
    }

    fun openHistoryRecord(record: ScanRecord) {
        currentJob?.cancel()
        currentJob = null
        patchJob?.cancel()
        cancelPatchWork()
        patchJob = null
        val findings: List<AnalysisResult> = try {
            AppJson.decodeOrNull<List<AnalysisResult>>(record.findingsJson) ?: emptyList()
        } catch (_: Throwable) {
            emptyList()
        }
        val appInfo: AppInfo? = try {
            AppJson.decodeOrNull<AppInfo>(record.appInfoJson)
        } catch (_: Throwable) {
            null
        }
        val profile: AppProfile? = try {
            record.profileJson?.let { AppJson.decodeOrNull<AppProfile>(it) }
        } catch (_: Throwable) {
            null
        }
        val risks: List<TamperRisk> = try {
            record.tamperJson?.let { AppJson.decodeOrNull<List<TamperRisk>>(it) } ?: emptyList()
        } catch (_: Throwable) {
            emptyList()
        }

        results.clear()
        results.addAll(findings.map {
            it.copy(
                steps = it.steps.orEmpty(),
                evidence = it.evidence.orEmpty(),
                scoreBreakdown = it.scoreBreakdown.orEmpty(),
                callerSignatures = it.callerSignatures.orEmpty()
            )
        })
        targetName.value = record.fileName
        val infoWithIcon = (appInfo ?: AppInfo(
            label = record.appLabel,
            packageName = record.packageName,
            versionName = record.versionName,
            versionCode = record.versionCode
        )).copy(icon = decodeAppIcon(record.iconPng))
        appInfoState.value = infoWithIcon
        profileState.value = profile
        tamperRisks.value = risks
        plans.value = emptyMap()
        activeBundle = null
        patchedApk.value = null
        patchReport.value = null
        dryRunResult.value = null
        isDryRunning.value = false
        pendingInstall = emptyList()
        patchStatus.value = null
        errorMessage.value = null
        isImporting.value = false
        isScanning.value = false
        isPatching.value = false
        hasScanned.value = true
        renameLabel.value = ""
        packageId.value = ""
        activeSourceUri = null
        historyView.value = true
        canReloadHistory.value = !record.sourceUri.isNullOrBlank()
        currentHistoryUri.value = record.sourceUri
        scanKey.longValue++
        selectedFindings.clear()
        persistSession()
    }

    private fun rescanUri(raw: String?) {
        if (raw.isNullOrBlank()) {
            errorMessage.value = "No saved source URI for this history entry. Tap NEW and select the file again."
            return
        }
        processUri(
            raw.toUri(),
            unreadableMessage = "The saved file can no longer be opened. Tap NEW and select it again.",
            autoScan = true
        )
    }

    fun rescanHistoryRecord(record: ScanRecord) = rescanUri(record.sourceUri)

    fun reloadCurrentHistory() = rescanUri(currentHistoryUri.value)

    /**
     * Rollback: copies the currently loaded original APK into the patched
     * outputs folder and points the UI share/install actions at it, so a
     * bad patch can be undone without re-importing the file. Single APKs
     * only (a merged/split restore needs a relink this app cannot do).
     */
    fun restoreOriginal() {
        val bundle = activeBundle
        if (bundle == null) {
            errorMessage.value = "No app is currently loaded to restore."
            return
        }
        if (bundle.isContainer) {
            errorMessage.value = "Restore is only available for single APKs, not bundles."
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val dir = File(
                    appContext.getExternalFilesDir(null) ?: appContext.filesDir, "patched"
                ).apply { mkdirs() }
                val stem = bundle.base.name.removeSuffix(".apk")
                val restored = File(
                    dir,
                    ApkPatcher.patchedOutputName(
                        "$stem-original", System.currentTimeMillis(), "apk"
                    )
                )
                bundle.base.copyTo(restored, overwrite = true)
                withContext(Dispatchers.Main) {
                    if (activeBundle === bundle) {
                        patchedApk.value = restored
                        patchReport.value = null
                        patchStatus.value = "Original (unpatched) APK restored to outputs."
                    }
                }
                AppLog.info("patch", "restored original", mapOf("file" to restored.name))
            } catch (t: Throwable) {
                if (t is kotlinx.coroutines.CancellationException) throw t
                withContext(Dispatchers.Main) {
                    if (activeBundle === bundle) {
                        errorMessage.value = "Restore failed: ${t.message ?: t.toString()}"
                    }
                }
            }
        }
    }

    fun installPatched() {
        val apks = pendingInstall
        if (apks.isEmpty()) {
            if (patchedApk.value != null) {
                errorMessage.value = "Patched output is missing. Patch the app again."
            }
            return
        }
        if (!canInstallPackages()) {
            requestInstallPermission()
            return
        }

        // Pre-flight signature check: patched APKs are signed with the
        // ApkPatcher key, so installing over the original (different
        // signature) fails inside the system installer with an opaque
        // INSTALL_FAILED_UPDATE_INCOMPATIBLE. Compare the installed
        // package's certificate with the patched file's up front and
        // tell the user to uninstall first. Fail-open: any check error
        // proceeds to the installer, which surfaces its own message.
        viewModelScope.launch(Dispatchers.IO) {
            val mismatch = signatureMismatchDetail(apks.firstOrNull())
            withContext(Dispatchers.Main) {
                if (mismatch != null) {
                    errorMessage.value = mismatch
                    return@withContext
                }
                if (apks.size == 1) {
                    val file = apks.first()
                    val uri = FileProvider.getUriForFile(
                        appContext, "${appContext.packageName}.fileprovider", file
                    )
                    val intent = Intent(Intent.ACTION_VIEW).apply {
                        setDataAndType(uri, "application/vnd.android.package-archive")
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    }
                    appContext.startActivity(intent)
                } else {
                    installSplits(apks)
                }
            }
        }
    }

    /**
     * Returns a user-facing explanation when [patchedFile]'s package is
     * already installed with a different signing certificate than the
     * patched file's, else null (not installed, same signature, or the
     * check could not be completed).
     */
    private fun signatureMismatchDetail(patchedFile: File?): String? {
        if (patchedFile == null || !patchedFile.isFile) return null
        return try {
            val pm = appContext.packageManager
            @Suppress("DEPRECATION")
            val archiveInfo = pm.getPackageArchiveInfo(patchedFile.absolutePath, 0)
                ?: return null
            val pkg = archiveInfo.packageName?.takeIf { it.isNotBlank() } ?: return null
            val installedInfo = try {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(
                    pkg,
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES
                    } else {
                        android.content.pm.PackageManager.GET_SIGNATURES
                    }
                )
            } catch (_: android.content.pm.PackageManager.NameNotFoundException) {
                return null // Not installed: installer will do a fresh install.
            }
            val installedDigests: List<String> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val signingInfo = installedInfo.signingInfo ?: return null
                val certs = signingInfo.signingCertificateHistory?.toList()
                    ?: signingInfo.apkContentsSigners?.toList().orEmpty()
                certs.map { sha256Hex(it.toByteArray()) }
            } else {
                @Suppress("DEPRECATION")
                installedInfo.signatures?.map { sha256Hex(it.toByteArray()) }.orEmpty()
            }
            if (installedDigests.isEmpty()) return null
            val patchedDigest = CertificateReader.read(patchedFile)?.sha256 ?: return null
            if (patchedDigest.lowercase() in installedDigests.map { it.lowercase() }) {
                null
            } else {
                "An app with package $pkg is already installed, but it was signed with a " +
                    "different key than this patched copy. Uninstall the installed app " +
                    "first (its data will be cleared), then install the patched APK."
            }
        } catch (t: CancellationException) {
            throw t
        } catch (_: Throwable) {
            null
        }
    }

    private fun sha256Hex(bytes: ByteArray): String =
        java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }

    private fun installSplits(apks: List<File>) {
        viewModelScope.launch(Dispatchers.IO) {
            val installer = appContext.packageManager.packageInstaller
            var sessionId = -1
            try {
                val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
                params.setSize(apks.sumOf { it.length() })
                sessionId = installer.createSession(params)
                // Real install progress (system writes + verification) via
                // SessionCallback; unregistered on finish or failure.
                val progressCallback = object : PackageInstaller.SessionCallback() {
                    // Remaining abstract members (onCreated since API 21,
                    // onBadgingChanged/onActiveChanged added in later SDKs):
                    // no-ops, we only report progress and finish.
                    override fun onCreated(id: Int) = Unit

                    override fun onBadgingChanged(id: Int) = Unit

                    override fun onActiveChanged(id: Int, active: Boolean) = Unit

                    override fun onProgressChanged(id: Int, progress: Float) {
                        val text = "Installing… ${(progress * 100).toInt()}%"
                        patchStatus.value = text
                        ScanForegroundService.setStatus(text)
                    }

                    override fun onFinished(id: Int, success: Boolean) {
                        patchStatus.value = null
                        runCatching { installer.unregisterSessionCallback(this) }
                        if (installSessionCallback === this) installSessionCallback = null
                    }
                }
                installSessionCallback = progressCallback
                runCatching {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        installer.registerSessionCallback(
                            progressCallback, Handler(Looper.getMainLooper())
                        )
                    } else {
                        installer.registerSessionCallback(progressCallback)
                    }
                }
                val session = installer.openSession(sessionId)
                try {
                    apks.forEachIndexed { index, apk ->
                        val name = "split_$index.apk"
                        session.openWrite(name, 0, apk.length()).use { out ->
                            apk.inputStream().use { input -> input.copyTo(out) }
                            session.fsync(out)
                        }
                    }
                    val callback = Intent(ACTION_INSTALL_RESULT).setPackage(appContext.packageName)
                    val flags = PendingIntent.FLAG_UPDATE_CURRENT or
                        (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0)
                    val pending = PendingIntent.getBroadcast(appContext, 0, callback, flags)
                    session.commit(pending.intentSender)
                } finally {
                    session.close()
                }
            } catch (t: CancellationException) {
                if (sessionId != -1) {
                    runCatching { installer.abandonSession(sessionId) }
                }
                installSessionCallback?.let { cb ->
                    runCatching { installer.unregisterSessionCallback(cb) }
                }
                installSessionCallback = null
                throw t
            } catch (t: Throwable) {
                if (sessionId != -1) {
                    runCatching { installer.abandonSession(sessionId) }
                }
                installSessionCallback?.let { cb ->
                    runCatching { installer.unregisterSessionCallback(cb) }
                }
                installSessionCallback = null
                withContext(Dispatchers.Main) {
                    errorMessage.value = "Could not start split install: ${t.message ?: t.toString()}"
                }
            }
        }
    }

    fun reset() {
        currentJob?.cancel()
        currentJob = null
        patchJob?.cancel()
        cancelPatchWork()
        patchJob = null
        dryRunJob?.cancel()
        dryRunJob = null
        batchJob?.cancel()
        batchJob = null
        batchRunning.value = false
        scanTickerJob?.cancel()
        scanTickerJob = null
        excludedSplitNames.value = emptySet()
        pairIpStripWarning.value = null
        pendingStripSelected = null
        pendingStripRename = null
        pendingStripPackage = null
        pendingStripInstaller = null
        scanDiff.value = null
        scanDiffTitle.value = null
        lastError.value = null
        results.clear()
        patchedApk.value = null
        patchReport.value = null
        dryRunResult.value = null
        isDryRunning.value = false
        pendingInstall = emptyList()
        patchStatus.value = null
        errorMessage.value = null
        profileState.value = null
        plans.value = emptyMap()
        appInfoState.value = null
        tamperRisks.value = emptyList()
        historyView.value = false
        canReloadHistory.value = false
        currentHistoryUri.value = null
        activeBundle = null
        activeSourceUri = null
        targetName.value = null
        isImporting.value = false
        isScanning.value = false
        isPatching.value = false
        hasScanned.value = false
        renameLabel.value = ""
        packageId.value = ""
        scanKey.longValue++
        selectedFindings.clear()
        persistSession()
        updateForegroundState()
    }

    fun selfVersionString(): String = try {
        val info = appContext.packageManager.getPackageInfo(appContext.packageName, 0)
        "v${info.versionName ?: "?"}"
    } catch (_: Throwable) {
        "v?"
    }
}
