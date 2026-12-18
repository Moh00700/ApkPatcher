package com.apkpatcher

import android.content.Intent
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
import androidx.core.content.FileProvider
import com.apkpatcher.analyzer.ApkAnalyzer
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.patcher.ApkPatcher
import com.apkpatcher.ui.ApkPatcherTheme
import com.apkpatcher.ui.ScannerScreen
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
    private var targetFile: File? = null
    private var currentJob: Job? = null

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
        errorMessage.value = null
        currentJob?.cancel()

        val file = FileUtil.copyUriToCache(uri, this)
        if (file == null) {
            isScanning.value = false
            errorMessage.value = "Could not read the selected APK"
            return
        }

        targetFile = file
        targetName.value = file.name
        scanFile(file)
    }

    private fun scanFile(file: File) {
        isScanning.value = true
        currentJob = scope.launch(Dispatchers.IO) {
            Log.d("ApkPatcher", "Scanning ${file.name}")
            try {
                ApkAnalyzer.scan(file) { result ->
                    scope.launch(Dispatchers.Main) { results.add(result) }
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

    private fun autoPatch() {
        val source = targetFile ?: return
        if (isPatching.value) return

        val findings = results.toList()
        isPatching.value = true
        patchStatus.value = "Preparing…"
        patchedApk.value = null
        errorMessage.value = null

        scope.launch(Dispatchers.IO) {
            try {
                val outDir = getExternalFilesDir(null) ?: filesDir
                val out = File(outDir, "patched-${System.currentTimeMillis()}.apk")

                ApkPatcher.patch(this@MainActivity, source, out, findings) { msg ->
                    scope.launch(Dispatchers.Main) { patchStatus.value = msg }
                }

                withContext(Dispatchers.Main) {
                    patchedApk.value = out
                    patchStatus.value = null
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

    private fun installApk(file: File) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !packageManager.canRequestPackageInstalls()) {
            startActivity(
                Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:$packageName")
                )
            )
            return
        }

        val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", file)
        val intent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        startActivity(intent)
    }

    private fun reset() {
        currentJob?.cancel()
        results.clear()
        patchedApk.value = null
        patchStatus.value = null
        errorMessage.value = null
        targetFile = null
        targetName.value = null
        isScanning.value = false
        isPatching.value = false
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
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
                    onPickApk = {
                        isScanning.value = true
                        pickApk.launch("application/vnd.android.package-archive")
                    },
                    onCancelScan = {
                        currentJob?.cancel()
                        isScanning.value = false
                    },
                    onAutoPatch = ::autoPatch,
                    onInstall = { patchedApk.value?.let { installApk(it) } },
                    onReset = ::reset,
                    onDismissError = { errorMessage.value = null }
                )
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        scope.cancel()
    }
}
