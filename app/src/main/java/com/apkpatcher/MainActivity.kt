package com.apkpatcher

import android.net.Uri
import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import com.apkpatcher.ui.ApkPatcherTheme
import com.apkpatcher.ui.ScannerScreen
import com.apkpatcher.analyzer.ApkAnalyzer
import com.apkpatcher.analyzer.AnalysisResult
import kotlinx.coroutines.*
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList

class MainActivity : ComponentActivity() {
    private val scope = MainScope()
    private val results = CopyOnWriteArrayList<AnalysisResult>()
    private val job = Job()
    private var currentJob: Job? = null

    private val pickApk = registerForActivityResult(ActivityResultContracts.GetContent()) { uri: Uri? ->
        uri ?: return@registerForActivityResult
        val file = File(cacheDir, "target.apk")
        contentResolver.openInputStream(uri)?.use { input ->
            file.outputStream().use { output -> input.copyTo(output) }
        }
        scanFile(file)
    }

    private fun scanFile(file: File) {
        results.clear()
        currentJob?.cancel()
        currentJob = scope.launch(Dispatchers.IO + job) {
            Log.d("ApkPatcher", "Starting deep analysis on ${file.name}")
            ApkAnalyzer.scan(file) { result ->
                results.add(result)
            }
            withContext(Dispatchers.Main) {
                // UI handles state via callback
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            ApkPatcherTheme {
                ScannerScreen(
                    onPickApk = { pickApk.launch("application/vnd.android.package-archive") },
                    results = results,
                    onCancel = { currentJob?.cancel(); results.clear() }
                )
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        scope.cancel()
    }
}
