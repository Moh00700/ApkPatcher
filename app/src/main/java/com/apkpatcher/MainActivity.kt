package com.apkpatcher

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import com.apkpatcher.analyzer.ApkAnalyzer
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.AppInfo
import com.apkpatcher.analyzer.AppInfoReader
import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.analyzer.AppProfiler
import com.apkpatcher.analyzer.AssetGateScanner
import com.apkpatcher.analyzer.EngineWorkflowScanner
import com.apkpatcher.analyzer.NativeResourceScanner
import com.apkpatcher.analyzer.TamperDetector
import com.apkpatcher.analyzer.TamperRisk
import com.apkpatcher.analyzer.decodeAppIcon
import com.apkpatcher.analyzer.encodeAppIconBase64
import com.apkpatcher.data.local.ScanHistoryDao
import com.apkpatcher.data.local.ScanRecord
import com.apkpatcher.patcher.ApkPatcher
import com.apkpatcher.ui.ApkPatcherTheme
import com.apkpatcher.ui.ScannerScreen
import com.apkpatcher.ui.ThemeMode
import com.apkpatcher.util.ApkBundle
import com.apkpatcher.util.ApkContainer
import com.apkpatcher.util.FileUtil
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.lang.reflect.Type
import javax.inject.Inject

@AndroidEntryPoint
class MainActivity : ComponentActivity() {
    @Inject lateinit var historyDao: ScanHistoryDao

    private val scope = MainScope()
    private val gson = Gson()
    private val findingsListType: Type = object : TypeToken<List<AnalysisResult>>() {}.type
    private val tamperListType: Type = object : TypeToken<List<TamperRisk>>() {}.type

    private val results = mutableStateListOf<AnalysisResult>()
    private val isScanning = mutableStateOf(false)
    private val isPatching = mutableStateOf(false)
    private val patchStatus = mutableStateOf<String?>(null)
    private val patchedApk = mutableStateOf<File?>(null)
    private val patchReport = mutableStateOf<ApkPatcher.PatchReport?>(null)
    private val targetName = mutableStateOf<String?>(null)
    private val errorMessage = mutableStateOf<String?>(null)
    private val profileState = mutableStateOf<AppProfile?>(null)
    private val plans = mutableStateOf<Map<String, ApkPatcher.PlannedPatch>>(emptyMap())
    private val appInfoState = mutableStateOf<AppInfo?>(null)
    private val tamperRisks = mutableStateOf<List<TamperRisk>>(emptyList())
    private val historyState = mutableStateListOf<ScanRecord>()
    private val autoSelectAll = mutableStateOf(true)
    private val themeModeState = mutableStateOf(ThemeMode.CYBER)
    private val saveHistory = mutableStateOf(true)
    private val historyView = mutableStateOf(false)
    private val canReloadHistory = mutableStateOf(false)
    private val currentHistoryUri = mutableStateOf<String?>(null)
    private val scanKey = mutableStateOf(0L)

    private val prefs by lazy {
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    }

    private var activeBundle: ApkBundle? = null
    private var pendingInstall: List<File> = emptyList()
    private var currentJob: Job? = null
    private var patchJob: Job? = null

    private val installReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent == null) return
            val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
            when (status) {
                PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                    @Suppress("DEPRECATION")
                    val confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT) as? Intent
                    if (confirm != null) startActivity(confirm)
                }
                PackageInstaller.STATUS_SUCCESS -> patchStatus.value = null
                else -> {
                    val msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
                    errorMessage.value = "Install failed: ${msg ?: "status $status"}"
                }
            }
        }
    }

    private val pickApk = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) {
            isScanning.value = false
            return@registerForActivityResult
        }
        val reject = FileUtil.rejectReason(uri, this)
        if (reject != null) {
            errorMessage.value = reject
            isScanning.value = false
            return@registerForActivityResult
        }
        runCatching {
            contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        processUri(uri)
    }

    private fun processUri(
        uri: Uri,
        unreadableMessage: String = "Could not read the selected file"
    ) {
        results.clear()
        patchedApk.value = null
        patchReport.value = null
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
        patchStatus.value = null
        targetName.value = null
        currentJob?.cancel()
        currentJob = null
        patchJob?.cancel()
        patchJob = null
        isPatching.value = false
        scanKey.value++

        val sourceUri = uri.toString()
        val shouldSaveHistory = saveHistory.value
        isScanning.value = true

        currentJob = scope.launch(Dispatchers.IO) {
            val thisJob = coroutineContext[Job]
            try {
                FileUtil.cleanStaleCache(cacheDir)
                val file = FileUtil.copyUriToCache(uri, this@MainActivity)
                if (file == null) {
                    withContext(Dispatchers.Main) {
                        if (currentJob === thisJob) {
                            isScanning.value = false
                            errorMessage.value = unreadableMessage
                        }
                    }
                    return@launch
                }
                withContext(Dispatchers.Main) {
                    if (currentJob === thisJob) targetName.value = file.name
                }

                val bundle = ApkContainer.open(file, cacheDir)
                val profile = AppProfiler.profile(bundle.allApks)
                val appInfo = AppInfoReader.read(
                    this@MainActivity,
                    bundle.base,
                    file,
                    bundle.splits.size
                )
                val risks = detectTamper(listOf(bundle.base) + bundle.splits)
                withContext(Dispatchers.Main) {
                    if (currentJob === thisJob) {
                        activeBundle = bundle
                        profileState.value = profile
                        appInfoState.value = appInfo
                        tamperRisks.value = risks
                    }
                }

                Log.d(
                    "ApkPatcher",
                    "Scanning ${bundle.base.name} (+${bundle.splits.size} splits), engine=${profile.engine}"
                )

                analyze(bundle.base, thisJob)
                for (split in bundle.splits) {
                    analyze(split, thisJob)
                }
                for (apk in bundle.allApks) {
                    analyzeAssets(apk, thisJob)
                }
                analyzeNativeResources(bundle.allApks, thisJob)
                analyzeEngine(bundle.allApks, profile.engine, thisJob)

                val snapshot = withContext(Dispatchers.Main) {
                    if (currentJob === thisJob) results.toList() else emptyList()
                }
                val planned = try {
                    ApkPatcher.plan(this@MainActivity, bundle.base, snapshot)
                } catch (t: CancellationException) {
                    throw t
                } catch (_: Throwable) {
                    emptyList()
                }
                withContext(Dispatchers.Main) {
                    if (currentJob === thisJob) {
                        plans.value = planned.associateBy { it.signature }
                    }
                }

                if (shouldSaveHistory && currentJob === thisJob && thisJob?.isActive == true) {
                    val record = ScanRecord(
                        fileName = bundle.source.name,
                        appLabel = appInfo.label,
                        packageName = appInfo.packageName,
                        versionName = appInfo.versionName,
                        versionCode = appInfo.versionCode,
                        findingCount = snapshot.size,
                        patchableCount = snapshot.count { it.patchable },
                        rootCount = snapshot.count { it.type == AnalysisResult.Type.ROOT_GATE },
                        appInfoJson = gson.toJson(appInfo),
                        profileJson = gson.toJson(profile),
                        findingsJson = gson.toJson(snapshot),
                        tamperJson = gson.toJson(risks),
                        sourceUri = sourceUri,
                        iconPng = encodeAppIconBase64(appInfo.icon)
                    )
                    try {
                        historyDao.insert(record)
                        historyDao.trim()
                    } catch (_: Throwable) {
                        // History is best-effort; a storage failure must not fail the scan.
                    }
                }
            } catch (t: CancellationException) {
                throw t
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    if (currentJob === thisJob) {
                        errorMessage.value = t.message ?: t.toString()
                    }
                }
            } finally {
                withContext(NonCancellable + Dispatchers.Main) {
                    if (currentJob === thisJob) isScanning.value = false
                }
            }
        }
    }

    private suspend fun detectTamper(apks: List<File>): List<TamperRisk> {
        val out = LinkedHashMap<String, TamperRisk>()
        for (apk in apks) {
            try {
                for (risk in TamperDetector.detect(apk)) {
                    out.putIfAbsent("${risk.kind}|${risk.location}", risk)
                }
            } catch (_: Throwable) {
                // Tamper detection is advisory; never fail the scan.
            }
        }
        return out.values
            .sortedWith(compareBy<TamperRisk>({ it.severity.ordinal }, { it.kind.ordinal }, { it.location }))
            .take(12)
    }

    private suspend fun analyzeAssets(apk: File, job: Job?) {
        try {
            val findings = AssetGateScanner.scan(apk)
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
        } catch (_: Throwable) {
            // Asset scanning is best-effort; never fail the dex scan.
        }
    }

    private suspend fun analyzeNativeResources(apks: List<File>, job: Job?) {
        try {
            val findings = NativeResourceScanner.scan(apks)
            if (findings.isNotEmpty()) {
                withContext(Dispatchers.Main) {
                    if (currentJob === job) results.addAll(findings)
                }
            }
        } catch (t: CancellationException) {
            throw t
        } catch (_: Throwable) {
            // Native/resource scanning is best-effort; never fail the dex scan.
        }
    }

    private suspend fun analyzeEngine(
        apks: List<File>,
        engine: AppProfile.Engine,
        job: Job?
    ) {
        try {
            val findings = EngineWorkflowScanner.scan(apks, engine)
            if (findings.isNotEmpty()) {
                withContext(Dispatchers.Main) {
                    if (currentJob === job) results.addAll(findings)
                }
            }
        } catch (t: CancellationException) {
            throw t
        } catch (_: Throwable) {
            // Engine-specific scanning is best-effort; never fail the dex scan.
        }
    }

    private suspend fun analyze(apk: File, job: Job?) {
        try {
            ApkAnalyzer.scan(apk) { result ->
                scope.launch(Dispatchers.Main) {
                    if (currentJob === job) results.add(result)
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

    private fun autoPatch(selected: List<AnalysisResult>) {
        val bundle = activeBundle ?: return
        if (isPatching.value) return
        if (selected.isEmpty()) return

        val findings = selected
        isPatching.value = true
        patchStatus.value = "Preparing…"
        patchedApk.value = null
        patchReport.value = null
        pendingInstall = emptyList()
        errorMessage.value = null
        patchJob?.cancel()

        patchJob = scope.launch(Dispatchers.IO) {
            val thisJob = coroutineContext[Job]
            try {
                val outDir = getExternalFilesDir(null) ?: filesDir
                if (bundle.splits.isNotEmpty()) {
                    val report = ApkPatcher.patchBundle(
                        this@MainActivity,
                        bundle.base,
                        bundle.splits,
                        outDir,
                        findings
                    ) { msg ->
                        scope.launch(Dispatchers.Main) {
                            if (patchJob === thisJob) patchStatus.value = msg
                        }
                    }
                    FileUtil.pruneOldOutputs(outDir, 3)
                    withContext(Dispatchers.Main) {
                        if (patchJob === thisJob) {
                            pendingInstall = report.apks
                            patchedApk.value = report.archive
                            patchReport.value = report.report
                            patchStatus.value = null
                        }
                    }
                } else {
                    val out = File(outDir, "patched-${System.currentTimeMillis()}.apk")
                    val report = ApkPatcher.patch(this@MainActivity, bundle.base, out, findings) { msg ->
                        scope.launch(Dispatchers.Main) {
                            if (patchJob === thisJob) patchStatus.value = msg
                        }
                    }
                    FileUtil.pruneOldOutputs(outDir, 3)
                    withContext(Dispatchers.Main) {
                        if (patchJob === thisJob) {
                            pendingInstall = listOf(out)
                            patchedApk.value = out
                            patchReport.value = report
                            patchStatus.value = null
                        }
                    }
                }
            } catch (t: CancellationException) {
                throw t
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    if (patchJob === thisJob) {
                        errorMessage.value = t.message ?: t.toString()
                        patchStatus.value = null
                    }
                }
            } finally {
                withContext(NonCancellable + Dispatchers.Main) {
                    if (patchJob === thisJob) isPatching.value = false
                }
            }
        }
    }

    private fun canInstallPackages(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.O || packageManager.canRequestPackageInstalls()

    private fun requestInstallPermission() {
        runCatching {
            startActivity(
                Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:$packageName")
                )
            )
        }
    }

    private fun openHistoryRecord(record: ScanRecord) {
        currentJob?.cancel()
        currentJob = null
        patchJob?.cancel()
        patchJob = null
        val findings: List<AnalysisResult> = try {
            gson.fromJson(record.findingsJson, findingsListType) ?: emptyList()
        } catch (_: Throwable) {
            emptyList()
        }
        val appInfo: AppInfo? = try {
            gson.fromJson(record.appInfoJson, AppInfo::class.java)
        } catch (_: Throwable) {
            null
        }
        val profile: AppProfile? = try {
            record.profileJson?.let { gson.fromJson(it, AppProfile::class.java) }
        } catch (_: Throwable) {
            null
        }
        val risks: List<TamperRisk> = try {
            record.tamperJson?.let { gson.fromJson(it, tamperListType) } ?: emptyList()
        } catch (_: Throwable) {
            emptyList()
        }

        results.clear()
        results.addAll(findings)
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
        pendingInstall = emptyList()
        patchStatus.value = null
        errorMessage.value = null
        isScanning.value = false
        isPatching.value = false
        historyView.value = true
        canReloadHistory.value = !record.sourceUri.isNullOrBlank()
        currentHistoryUri.value = record.sourceUri
        scanKey.value++
    }

    private fun rescanUri(raw: String?) {
        if (raw.isNullOrBlank()) {
            errorMessage.value = "No saved source URI for this history entry. Tap NEW and select the file again."
            return
        }
        processUri(
            Uri.parse(raw),
            unreadableMessage = "The saved file can no longer be opened. Tap NEW and select it again."
        )
    }

    private fun rescanHistoryRecord(record: ScanRecord) = rescanUri(record.sourceUri)

    private fun reloadCurrentHistory() = rescanUri(currentHistoryUri.value)

    private fun installPatched() {
        val apks = pendingInstall
        if (apks.isEmpty()) return
        if (!canInstallPackages()) {
            requestInstallPermission()
            return
        }

        if (apks.size == 1) {
            val file = apks.first()
            val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", file)
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            startActivity(intent)
        } else {
            installSplits(apks)
        }
    }

    private fun installSplits(apks: List<File>) {
        scope.launch(Dispatchers.IO) {
            val installer = packageManager.packageInstaller
            var sessionId = -1
            try {
                val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
                params.setSize(apks.sumOf { it.length() })
                sessionId = installer.createSession(params)
                val session = installer.openSession(sessionId)
                try {
                    apks.forEachIndexed { index, apk ->
                        val name = "split_$index.apk"
                        session.openWrite(name, 0, apk.length()).use { out ->
                            apk.inputStream().use { input -> input.copyTo(out) }
                            session.fsync(out)
                        }
                    }
                    val callback = Intent(ACTION_INSTALL_RESULT).setPackage(packageName)
                    val flags = PendingIntent.FLAG_UPDATE_CURRENT or
                        (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0)
                    val pending = PendingIntent.getBroadcast(this@MainActivity, 0, callback, flags)
                    session.commit(pending.intentSender)
                } finally {
                    session.close()
                }
            } catch (t: Throwable) {
                if (sessionId != -1) {
                    runCatching { installer.abandonSession(sessionId) }
                }
                withContext(Dispatchers.Main) {
                    errorMessage.value = "Could not start split install: ${t.message ?: t.toString()}"
                }
            }
        }
    }

    private fun reset() {
        currentJob?.cancel()
        currentJob = null
        patchJob?.cancel()
        patchJob = null
        results.clear()
        patchedApk.value = null
        patchReport.value = null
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
        targetName.value = null
        isScanning.value = false
        isPatching.value = false
        scanKey.value++
    }

    private fun selfVersionString(): String = try {
        val info = packageManager.getPackageInfo(packageName, 0)
        val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            info.versionCode.toLong()
        }
        "v${info.versionName ?: "?"} ($code)"
    } catch (_: Throwable) {
        "v?"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ContextCompat.registerReceiver(
            this,
            installReceiver,
            IntentFilter(ACTION_INSTALL_RESULT),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )

        autoSelectAll.value = prefs.getBoolean(KEY_AUTO_SELECT, true)
        saveHistory.value = prefs.getBoolean(KEY_SAVE_HISTORY, true)
        themeModeState.value = try {
            ThemeMode.valueOf(
                prefs.getString(KEY_THEME, ThemeMode.CYBER.name) ?: ThemeMode.CYBER.name
            )
        } catch (_: Throwable) {
            ThemeMode.CYBER
        }

        scope.launch {
            historyDao.observeRecent().collect { records ->
                withContext(Dispatchers.Main) {
                    historyState.clear()
                    historyState.addAll(records)
                }
            }
        }

        val selfVersion = selfVersionString()

        setContent {
            ApkPatcherTheme(mode = themeModeState.value) {
                ScannerScreen(
                    targetName = targetName.value,
                    isScanning = isScanning.value,
                    isPatching = isPatching.value,
                    patchStatus = patchStatus.value,
                    patchedApkPath = patchedApk.value?.absolutePath,
                    patchReport = patchReport.value,
                    errorMessage = errorMessage.value,
                    results = results,
                    profile = profileState.value,
                    plan = plans.value,
                    appInfo = appInfoState.value,
                    tamperRisks = tamperRisks.value,
                    history = historyState,
                    autoSelectAll = autoSelectAll.value,
                    saveHistory = saveHistory.value,
                    appVersion = selfVersion,
                    scanKey = scanKey.value,
                    isHistoryView = historyView.value,
                    canReloadHistory = canReloadHistory.value,
                    themeMode = themeModeState.value,
                    onThemeModeChange = { mode ->
                        themeModeState.value = mode
                        prefs.edit().putString(KEY_THEME, mode.name).apply()
                    },
                    onPickApk = { pickApk.launch(arrayOf("*/*")) },
                    onCancelScan = {
                        currentJob?.cancel()
                        currentJob = null
                        isScanning.value = false
                    },
                    onAutoPatch = { selected -> autoPatch(selected) },
                    onInstall = ::installPatched,
                    onReset = ::reset,
                    onDismissError = { errorMessage.value = null },
                    onOpenHistoryRecord = ::openHistoryRecord,
                    onRescanHistoryRecord = ::rescanHistoryRecord,
                    onReloadHistory = ::reloadCurrentHistory,
                    onDeleteHistory = { id ->
                        scope.launch(Dispatchers.IO) {
                            runCatching { historyDao.deleteById(id) }
                        }
                    },
                    onClearHistory = {
                        scope.launch(Dispatchers.IO) {
                            runCatching { historyDao.clear() }
                        }
                    },
                    onAutoSelectAllChange = { enabled ->
                        autoSelectAll.value = enabled
                        prefs.edit().putBoolean(KEY_AUTO_SELECT, enabled).apply()
                    },
                    onSaveHistoryChange = { enabled ->
                        saveHistory.value = enabled
                        prefs.edit().putBoolean(KEY_SAVE_HISTORY, enabled).apply()
                    },
                    onOpenInstallSettings = ::requestInstallPermission
                )
            }
        }
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(installReceiver) }
        super.onDestroy()
        scope.cancel()
    }

    companion object {
        private const val ACTION_INSTALL_RESULT = "com.apkpatcher.INSTALL_RESULT"
        private const val PREFS_NAME = "apkpatcher_settings"
        private const val KEY_AUTO_SELECT = "auto_select_all"
        private const val KEY_SAVE_HISTORY = "save_history"
        private const val KEY_THEME = "theme_mode"
    }
}
