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
import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.analyzer.AppProfiler
import com.apkpatcher.patcher.ApkPatcher
import com.apkpatcher.ui.ApkPatcherTheme
import com.apkpatcher.ui.ScannerScreen
import com.apkpatcher.util.ApkBundle
import com.apkpatcher.util.ApkContainer
import com.apkpatcher.util.FileUtil
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

@AndroidEntryPoint
class MainActivity : ComponentActivity() {
    private val scope = MainScope()
    private val results = mutableStateListOf<AnalysisResult>()
    private val isScanning = mutableStateOf(false)
    private val isPatching = mutableStateOf(false)
    private val patchStatus = mutableStateOf<String?>(null)
    private val patchedApk = mutableStateOf<File?>(null)
    private val targetName = mutableStateOf<String?>(null)
    private val errorMessage = mutableStateOf<String?>(null)
    private val profileState = mutableStateOf<AppProfile?>(null)
    private val plans = mutableStateOf<Map<String, ApkPatcher.PlannedPatch>>(emptyMap())

    private var activeBundle: ApkBundle? = null
    private var pendingInstall: List<File> = emptyList()
    private var currentJob: Job? = null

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

    private val pickApk = registerForActivityResult(ActivityResultContracts.GetContent()) { uri: Uri? ->
        if (uri == null) {
            isScanning.value = false
            return@registerForActivityResult
        }
        processUri(uri)
    }

    private fun processUri(uri: Uri) {
        results.clear()
        patchedApk.value = null
        pendingInstall = emptyList()
        errorMessage.value = null
        profileState.value = null
        plans.value = emptyMap()
        activeBundle = null
        patchStatus.value = null
        currentJob?.cancel()

        val file = FileUtil.copyUriToCache(uri, this)
        if (file == null) {
            isScanning.value = false
            errorMessage.value = "Could not read the selected APK"
            return
        }

        targetName.value = file.name
        isScanning.value = true

        currentJob = scope.launch(Dispatchers.IO) {
            try {
                val bundle = ApkContainer.open(file, cacheDir)
                activeBundle = bundle
                val profile = AppProfiler.profile(bundle.base)
                withContext(Dispatchers.Main) { profileState.value = profile }

                Log.d(
                    "ApkPatcher",
                    "Scanning ${bundle.base.name} (+${bundle.splits.size} splits), engine=${profile.engine}"
                )

                analyze(bundle.base)
                for (split in bundle.splits) {
                    analyze(split)
                }

                val snapshot = withContext(Dispatchers.Main) { results.toList() }
                val planned = try {
                    ApkPatcher.plan(this@MainActivity, bundle.base, snapshot)
                } catch (_: Throwable) {
                    emptyList()
                }
                withContext(Dispatchers.Main) {
                    plans.value = planned.associateBy { it.signature }
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    errorMessage.value = t.message ?: t.toString()
                }
            } finally {
                withContext(Dispatchers.Main) { isScanning.value = false }
            }
        }
    }

    private suspend fun analyze(apk: File) {
        try {
            ApkAnalyzer.scan(apk) { result ->
                scope.launch(Dispatchers.Main) { results.add(result) }
            }
        } catch (t: Throwable) {
            withContext(Dispatchers.Main) {
                errorMessage.value = t.message ?: t.toString()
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
        pendingInstall = emptyList()
        errorMessage.value = null

        scope.launch(Dispatchers.IO) {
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
                        scope.launch(Dispatchers.Main) { patchStatus.value = msg }
                    }
                    withContext(Dispatchers.Main) {
                        pendingInstall = report.apks
                        patchedApk.value = report.archive
                        patchStatus.value = null
                    }
                } else {
                    val out = File(outDir, "patched-${System.currentTimeMillis()}.apk")
                    ApkPatcher.patch(this@MainActivity, bundle.base, out, findings) { msg ->
                        scope.launch(Dispatchers.Main) { patchStatus.value = msg }
                    }
                    withContext(Dispatchers.Main) {
                        pendingInstall = listOf(out)
                        patchedApk.value = out
                        patchStatus.value = null
                    }
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    errorMessage.value = t.message ?: t.toString()
                    patchStatus.value = null
                }
            } finally {
                withContext(Dispatchers.Main) { isPatching.value = false }
            }
        }
    }

    private fun canInstallPackages(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.O || packageManager.canRequestPackageInstalls()

    private fun requestInstallPermission() {
        startActivity(
            Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:$packageName")
            )
        )
    }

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
        val installer = packageManager.packageInstaller
        try {
            val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
            params.setSize(apks.sumOf { it.length() })
            val sessionId = installer.createSession(params)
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
                val pending = PendingIntent.getBroadcast(this, 0, callback, flags)
                session.commit(pending.intentSender)
            } finally {
                session.close()
            }
        } catch (t: Throwable) {
            errorMessage.value = "Could not start split install: ${t.message ?: t.toString()}"
        }
    }

    private fun reset() {
        currentJob?.cancel()
        results.clear()
        patchedApk.value = null
        pendingInstall = emptyList()
        patchStatus.value = null
        errorMessage.value = null
        profileState.value = null
        plans.value = emptyMap()
        activeBundle = null
        targetName.value = null
        isScanning.value = false
        isPatching.value = false
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ContextCompat.registerReceiver(
            this,
            installReceiver,
            IntentFilter(ACTION_INSTALL_RESULT),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )

        setContent {
            ApkPatcherTheme {
                ScannerScreen(
                    targetName = targetName.value,
                    isScanning = isScanning.value,
                    isPatching = isPatching.value,
                    patchStatus = patchStatus.value,
                    patchedApkPath = patchedApk.value?.absolutePath,
                    errorMessage = errorMessage.value,
                    results = results,
                    profile = profileState.value,
                    plan = plans.value,
                    onPickApk = {
                        isScanning.value = true
                        pickApk.launch("application/vnd.android.package-archive")
                    },
                    onCancelScan = {
                        currentJob?.cancel()
                        isScanning.value = false
                    },
                    onAutoPatch = { selected -> autoPatch(selected) },
                    onInstall = ::installPatched,
                    onReset = ::reset,
                    onDismissError = { errorMessage.value = null }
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
    }
}
