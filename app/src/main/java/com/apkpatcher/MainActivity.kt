package com.apkpatcher

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.util.Log
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.content.IntentCompat
import com.apkpatcher.analyzer.ApkAnalyzer
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.AppInfo
import com.apkpatcher.analyzer.AppInfoReader
import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.analyzer.AppProfiler
import com.apkpatcher.analyzer.AssetGateScanner
import com.apkpatcher.analyzer.EngineWorkflowScanner
import com.apkpatcher.analyzer.NativeResourceScanner
import com.apkpatcher.analyzer.PairIpDisabler
import com.apkpatcher.analyzer.PairIpNativePatcher
import com.apkpatcher.analyzer.TamperDetector
import com.apkpatcher.analyzer.TamperRisk
import com.apkpatcher.analyzer.decodeAppIcon
import com.apkpatcher.analyzer.encodeAppIconBase64
import com.apkpatcher.data.local.ScanHistoryDao
import com.apkpatcher.data.local.ScanRecord
import com.apkpatcher.patcher.ApkPatcher
import com.apkpatcher.patcher.ManifestRenamer
import com.apkpatcher.ui.ApkPatcherTheme
import com.apkpatcher.ui.ScannerScreen
import com.apkpatcher.ui.ThemeMode
import com.apkpatcher.ui.ThemeStyle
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
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import javax.inject.Inject

@AndroidEntryPoint
class MainActivity : ComponentActivity() {
    @Inject lateinit var historyDao: ScanHistoryDao

    private val scope = MainScope()
    private val gson = Gson()
    private val findingsListType: Type = object : TypeToken<List<AnalysisResult>>() {}.type
    private val tamperListType: Type = object : TypeToken<List<TamperRisk>>() {}.type

    private val results = mutableStateListOf<AnalysisResult>()
    private val isImporting = mutableStateOf(false)
    private val isScanning = mutableStateOf(false)
    private val hasScanned = mutableStateOf(false)
    private val renameLabel = mutableStateOf("")
    private val packageId = mutableStateOf("")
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
    private val spoofInstallSource = mutableStateOf(false)
    private val themeModeState = mutableStateOf(ThemeMode.CYBER)
    private val themeStyleState = mutableStateOf(ThemeStyle.DARK)
    private val saveHistory = mutableStateOf(true)
    private val confettiEnabled = mutableStateOf(true)
    private val includeThirdParty = mutableStateOf(false)
    private val historyView = mutableStateOf(false)
    private val canReloadHistory = mutableStateOf(false)
    private val currentHistoryUri = mutableStateOf<String?>(null)
    private val scanKey = mutableStateOf(0L)

    private val prefs by lazy {
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    }

    private var activeBundle: ApkBundle? = null
    private var activeSourceUri: String? = null
    private var pendingInstall: List<File> = emptyList()
    private var pendingReportExport: String? = null
    private var pendingApkExport: File? = null
    private var currentJob: Job? = null
    private var patchJob: Job? = null

    private val exportReportLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri: Uri? ->
        val text = pendingReportExport
        pendingReportExport = null
        if (uri == null || text == null) return@registerForActivityResult
        scope.launch(Dispatchers.IO) {
            val result = runCatching {
                contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(text.toByteArray(Charsets.UTF_8))
                } ?: error("Could not open the selected file")
            }
            withContext(Dispatchers.Main) {
                result.onSuccess {
                    Toast.makeText(this@MainActivity, "Patch report exported", Toast.LENGTH_SHORT).show()
                }.onFailure {
                    errorMessage.value = "Export failed: ${it.message ?: it.toString()}"
                }
            }
        }
    }

    private val exportApkLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri: Uri? ->
        val file = pendingApkExport
        pendingApkExport = null
        if (uri == null || file == null) return@registerForActivityResult
        scope.launch(Dispatchers.IO) {
            val result = runCatching {
                contentResolver.openOutputStream(uri)?.use { out ->
                    file.inputStream().use { input -> input.copyTo(out) }
                } ?: error("Could not open the selected file")
            }
            withContext(Dispatchers.Main) {
                result.onSuccess {
                    Toast.makeText(this@MainActivity, "Saved ${file.name}", Toast.LENGTH_SHORT).show()
                }.onFailure {
                    errorMessage.value = "Export failed: ${it.message ?: it.toString()}"
                }
            }
        }
    }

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
        if (uri == null) return@registerForActivityResult
        val reject = FileUtil.rejectReason(uri, this)
        if (reject != null) {
            errorMessage.value = reject
            return@registerForActivityResult
        }
        runCatching {
            contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        processUri(uri)
    }

    private fun processUri(
        uri: Uri,
        unreadableMessage: String = "Could not read the selected file",
        autoScan: Boolean = false
    ) {
        currentJob?.cancel()
        currentJob = null
        patchJob?.cancel()
        patchJob = null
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
        activeSourceUri = null
        patchStatus.value = null
        targetName.value = null
        isImporting.value = false
        isScanning.value = false
        isPatching.value = false
        hasScanned.value = false
        renameLabel.value = ""
        packageId.value = ""
        scanKey.value++

        val sourceUri = uri.toString()
        val shouldSaveHistory = saveHistory.value
        isImporting.value = true

        val importJob = scope.launch(Dispatchers.IO) {
            val thisJob = coroutineContext[Job]
            try {
                FileUtil.cleanStaleCache(cacheDir)
                val file = FileUtil.copyUriToCache(uri, this@MainActivity)
                    ?: throw IllegalStateException(unreadableMessage)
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
                Log.d(
                    "ApkPatcher",
                    "Imported ${bundle.base.name} (+${bundle.splits.size} splits), engine=${profile.engine}"
                )
                withContext(Dispatchers.Main) {
                    if (currentJob === thisJob) {
                        activeBundle = bundle
                        activeSourceUri = sourceUri
                        profileState.value = profile
                        appInfoState.value = appInfo
                        tamperRisks.value = risks
                        isImporting.value = false
                        hasScanned.value = false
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
            }
        }
        currentJob = importJob
    }

    private fun startScan() {
        beginScan(cancelPrevious = true, shouldSaveHistory = saveHistory.value)
    }

    private fun beginScan(cancelPrevious: Boolean, shouldSaveHistory: Boolean) {
        val bundle = activeBundle
        if (bundle == null) {
            errorMessage.value = "Import an APK first, then tap Scan & analyze."
            return
        }
        if (isImporting.value || isScanning.value) return
        if (cancelPrevious) {
            currentJob?.cancel()
            currentJob = null
        }
        patchJob?.cancel()
        patchJob = null
        isPatching.value = false
        results.clear()
        plans.value = emptyMap()
        patchedApk.value = null
        patchReport.value = null
        pendingInstall = emptyList()
        patchStatus.value = null
        errorMessage.value = null
        isScanning.value = true
        hasScanned.value = false
        scanKey.value++

        val appInfo = appInfoState.value
        val profile = profileState.value
        val risks = tamperRisks.value
        val sourceUri = activeSourceUri
        val engine = profile?.engine ?: AppProfile.Engine.ANDROID

        val scanJob = scope.launch(Dispatchers.IO) {
            val thisJob = coroutineContext[Job]
            try {
                Log.d(
                    "ApkPatcher",
                    "Scanning ${bundle.base.name} (+${bundle.splits.size} splits), engine=$engine"
                )
                analyze(bundle.base, thisJob, bundle.base)
                for (split in bundle.splits) {
                    analyze(split, thisJob, bundle.base)
                }
                for (apk in bundle.allApks) {
                    analyzeAssets(apk, thisJob)
                }
                analyzeNativeResources(bundle.allApks, thisJob)
                analyzeEngine(bundle.allApks, engine, thisJob)
                if (currentJob !== thisJob || thisJob?.isActive != true) return@launch

                val snapshot = withContext(Dispatchers.Main) {
                    if (currentJob === thisJob) results.toList() else emptyList()
                }
                if (currentJob !== thisJob) return@launch
                val planned = try {
                    ApkPatcher.plan(this@MainActivity, bundle.base, snapshot, bundle.splits)
                } catch (t: CancellationException) {
                    throw t
                } catch (_: Throwable) {
                    emptyList()
                }
                withContext(Dispatchers.Main) {
                    if (currentJob === thisJob) {
                        plans.value = planned.associateBy { it.signature }
                        hasScanned.value = true
                    }
                }

                if (shouldSaveHistory && thisJob != null && currentJob === thisJob &&
                    thisJob.isActive && appInfo != null
                ) {
                    val record = ScanRecord(
                        fileName = bundle.source.name,
                        appLabel = appInfo.label,
                        packageName = appInfo.packageName,
                        versionName = appInfo.versionName,
                        versionCode = appInfo.versionCode,
                        findingCount = snapshot.size,
                        patchableCount = snapshot.count {
                            it.patchable && (
                                it.patchEngine != null ||
                                    it.type == AnalysisResult.Type.PAIRIP_GUARD ||
                                    it.type == AnalysisResult.Type.PAIRIP_NATIVE ||
                                    (profile?.dexPatchable ?: true)
                            )
                        },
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
        currentJob = scanJob
    }

    private fun cancelScan() {
        if (!isScanning.value) return
        currentJob?.cancel()
        currentJob = null
        isScanning.value = false
        hasScanned.value = false
        results.clear()
        plans.value = emptyMap()
        scanKey.value++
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

    private suspend fun analyze(apk: File, job: Job?, manifestApk: File = apk) {
        try {
            ApkAnalyzer.scan(apk, includeThirdParty.value) { result ->
                scope.launch(Dispatchers.Main) {
                    if (currentJob === job) results.add(result)
                }
            }
            PairIpDisabler.scan(apk) { result ->
                scope.launch(Dispatchers.Main) {
                    if (currentJob === job) results.add(result)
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

    private fun autoPatch(selected: List<AnalysisResult>, renameTo: String?, newPackage: String?) {
        val bundle = activeBundle ?: return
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
                        findings,
                        newLabel,
                        pkg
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
                            patchReport.value = enrichReport(report.report)
                            patchStatus.value = null
                        }
                    }
                } else {
                    val out = File(outDir, "patched-${System.currentTimeMillis()}.apk")
                    val report = ApkPatcher.patch(
                        this@MainActivity,
                        bundle.base,
                        out,
                        findings,
                        newLabel,
                        pkg
                    ) { msg ->
                        scope.launch(Dispatchers.Main) {
                            if (patchJob === thisJob) patchStatus.value = msg
                        }
                    }
                    FileUtil.pruneOldOutputs(outDir, 3)
                    withContext(Dispatchers.Main) {
                        if (patchJob === thisJob) {
                            pendingInstall = listOf(out)
                            patchedApk.value = out
                            patchReport.value = enrichReport(report)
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

    private fun enrichReport(report: ApkPatcher.PatchReport): ApkPatcher.PatchReport {
        val info = appInfoState.value
        val profile = profileState.value
        return report.copy(
            appLabel = info?.label.orEmpty(),
            packageName = info?.packageName.orEmpty(),
            versionName = info?.versionName.orEmpty(),
            engine = profile?.label.orEmpty(),
            sourceName = targetName.value.orEmpty(),
            createdAt = System.currentTimeMillis()
        )
    }

    private fun safeFileStem(): String {
        val info = appInfoState.value
        val raw = info?.packageName?.takeIf { it.isNotBlank() }
            ?: info?.label?.takeIf { it.isNotBlank() }
            ?: targetName.value?.substringBeforeLast('.')?.takeIf { it.isNotBlank() }
            ?: "app"
        return raw.replace(Regex("[^A-Za-z0-9._-]+"), "-").trim('-', '.', '_').ifBlank { "app" }
    }

    private fun reportFileName(): String {
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        return "patch-report-${safeFileStem()}-$stamp.txt"
    }

    private fun exportPatchReport() {
        val report = patchReport.value
        if (report == null) {
            errorMessage.value = "Patch the app first to create a report."
            return
        }
        pendingReportExport = report.toText()
        runCatching { exportReportLauncher.launch(reportFileName()) }
            .onFailure {
                pendingReportExport = null
                errorMessage.value = "Export failed: ${it.message ?: it.toString()}"
            }
    }

    private fun sharePatchReport() {
        val report = patchReport.value
        if (report == null) {
            errorMessage.value = "Patch the app first to create a report."
            return
        }
        scope.launch(Dispatchers.IO) {
            val result = runCatching {
                val dir = File(cacheDir, "reports").apply { mkdirs() }
                val file = File(dir, reportFileName())
                file.writeText(report.toText(), Charsets.UTF_8)
                FileProvider.getUriForFile(this@MainActivity, "$packageName.fileprovider", file)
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
                    runCatching { startActivity(Intent.createChooser(send, "Share patch report")) }
                        .onFailure { errorMessage.value = "Share failed: ${it.message ?: it.toString()}" }
                }.onFailure {
                    errorMessage.value = "Share failed: ${it.message ?: it.toString()}"
                }
            }
        }
    }

    private fun sharePatchedApk() {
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
            val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", file)
            val send = Intent(Intent.ACTION_SEND).apply {
                type = mime
                putExtra(Intent.EXTRA_STREAM, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                clipData = ClipData.newRawUri(file.name, uri)
            }
            startActivity(Intent.createChooser(send, "Share patched APK"))
        }.onFailure {
            errorMessage.value = "Share failed: ${it.message ?: it.toString()}"
        }
    }

    private fun exportPatchedApk() {
        val file = patchedApk.value
        if (file == null || !file.isFile) {
            errorMessage.value = "Patched output is missing. Patch the app again."
            return
        }
        pendingApkExport = file
        runCatching { exportApkLauncher.launch(file.name) }
            .onFailure {
                pendingApkExport = null
                errorMessage.value = "Export failed: ${it.message ?: it.toString()}"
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
        scanKey.value++
    }

    private fun rescanUri(raw: String?) {
        if (raw.isNullOrBlank()) {
            errorMessage.value = "No saved source URI for this history entry. Tap NEW and select the file again."
            return
        }
        processUri(
            Uri.parse(raw),
            unreadableMessage = "The saved file can no longer be opened. Tap NEW and select it again.",
            autoScan = true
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
        activeSourceUri = null
        targetName.value = null
        isImporting.value = false
        isScanning.value = false
        isPatching.value = false
        hasScanned.value = false
        renameLabel.value = ""
        packageId.value = ""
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
        enableEdgeToEdge()
        ContextCompat.registerReceiver(
            this,
            installReceiver,
            IntentFilter(ACTION_INSTALL_RESULT),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )

        autoSelectAll.value = prefs.getBoolean(KEY_AUTO_SELECT, true)
        spoofInstallSource.value = prefs.getBoolean(KEY_SPOOF_INSTALL_SOURCE, false)
        saveHistory.value = prefs.getBoolean(KEY_SAVE_HISTORY, true)
        confettiEnabled.value = prefs.getBoolean(KEY_CONFETTI, true)
        includeThirdParty.value = prefs.getBoolean(KEY_INCLUDE_THIRD_PARTY, false)
        themeModeState.value = try {
            ThemeMode.valueOf(
                prefs.getString(KEY_THEME, ThemeMode.CYBER.name) ?: ThemeMode.CYBER.name
            )
        } catch (_: Throwable) {
            ThemeMode.CYBER
        }
        themeStyleState.value = try {
            ThemeStyle.valueOf(
                prefs.getString(KEY_THEME_STYLE, ThemeStyle.DARK.name) ?: ThemeStyle.DARK.name
            )
        } catch (_: Throwable) {
            ThemeStyle.DARK
        }

        if (savedInstanceState == null) {
            handleIncomingIntent(intent)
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
            ApkPatcherTheme(mode = themeModeState.value, style = themeStyleState.value) {
                ScannerScreen(
                    targetName = targetName.value,
                    isImporting = isImporting.value,
                    isScanning = isScanning.value,
                    hasScanned = hasScanned.value,
                    renameLabel = renameLabel.value,
                    packageId = packageId.value,
                    includeThirdParty = includeThirdParty.value,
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
                    spoofInstallSource = spoofInstallSource.value,
                    saveHistory = saveHistory.value,
                    confettiEnabled = confettiEnabled.value,
                    appVersion = selfVersion,
                    scanKey = scanKey.value,
                    isHistoryView = historyView.value,
                    canReloadHistory = canReloadHistory.value,
                    themeMode = themeModeState.value,
                    themeStyle = themeStyleState.value,
                    onThemeModeChange = { mode ->
                        themeModeState.value = mode
                        prefs.edit().putString(KEY_THEME, mode.name).apply()
                    },
                    onThemeStyleChange = { style ->
                        themeStyleState.value = style
                        prefs.edit().putString(KEY_THEME_STYLE, style.name).apply()
                    },
                    onPickApk = { pickApk.launch(arrayOf("*/*")) },
                    onScan = ::startScan,
                    onCancelScan = ::cancelScan,
                    onRenameLabelChange = { renameLabel.value = it },
                    onPackageIdChange = { packageId.value = it },
                    onAutoPatch = { selected, newName, newPkg -> autoPatch(selected, newName, newPkg) },
                    onInstall = ::installPatched,
                    onShareReport = ::sharePatchReport,
                    onExportReport = ::exportPatchReport,
                    onShareApk = ::sharePatchedApk,
                    onExportApk = ::exportPatchedApk,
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
                    onSpoofInstallSourceChange = { enabled ->
                        spoofInstallSource.value = enabled
                        prefs.edit().putBoolean(KEY_SPOOF_INSTALL_SOURCE, enabled).apply()
                    },
                    onSaveHistoryChange = { enabled ->
                        saveHistory.value = enabled
                        prefs.edit().putBoolean(KEY_SAVE_HISTORY, enabled).apply()
                    },
                    onConfettiChange = { enabled ->
                        confettiEnabled.value = enabled
                        prefs.edit().putBoolean(KEY_CONFETTI, enabled).apply()
                    },
                    onIncludeThirdPartyChange = { enabled ->
                        includeThirdParty.value = enabled
                        prefs.edit().putBoolean(KEY_INCLUDE_THIRD_PARTY, enabled).apply()
                    },
                    onOpenInstallSettings = ::requestInstallPermission
                )
            }
        }
    }

    /** Opens an APK handed over via "Open with" or the share sheet. */
    private fun handleIncomingIntent(intent: Intent?) {
        if (intent == null) return
        val uri = when (intent.action) {
            Intent.ACTION_VIEW -> intent.data
            Intent.ACTION_SEND ->
                IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
            else -> null
        } ?: return
        processUri(uri, unreadableMessage = "Could not open the shared file")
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
        private const val KEY_SPOOF_INSTALL_SOURCE = "spoof_install_source"
        private const val KEY_SAVE_HISTORY = "save_history"
        private const val KEY_THEME = "theme_mode"
        private const val KEY_THEME_STYLE = "theme_style"
        private const val KEY_CONFETTI = "confetti_enabled"
        private const val KEY_INCLUDE_THIRD_PARTY = "include_third_party"
    }
}
