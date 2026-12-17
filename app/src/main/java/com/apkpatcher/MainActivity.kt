package com.apkpatcher

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.Text
import com.apkpatcher.analyzer.ApkAnalyzer
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.data.repository.AnalysisRepository
import com.apkpatcher.ui.ApkPatcherTheme
import com.apkpatcher.ui.ScannerScreen
import com.apkpatcher.util.FileUtil
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.*
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList

@AndroidEntryPoint
class MainActivity : ComponentActivity() {
    private val scope = MainScope()
    private val results = CopyOnWriteArrayList<AnalysisResult>()
    private var currentJob: Job? = null

    private val pickApk = registerForActivityResult(ActivityResultContracts.GetContent()) { uri: Uri? ->
        uri?.let { processUri(it) }
    }

    private fun processUri(uri: Uri) {
        results.clear()
        currentJob?.cancel()
        val file = FileUtil.copyUriToCache(uri, this) ?: return
        scanFile(file)
    }

    private fun scanFile(file: File) {
        currentJob = scope.launch(Dispatchers.IO) {
            Log.d("ApkPatcher", "Starting deep analysis on ${file.name}")
            ApkAnalyzer.scan(file) { result ->
                results.add(result)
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
