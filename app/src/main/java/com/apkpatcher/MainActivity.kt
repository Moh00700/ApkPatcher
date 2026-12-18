package com.apkpatcher

import android.net.Uri
import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import com.apkpatcher.analyzer.ApkAnalyzer
import com.apkpatcher.analyzer.AnalysisResult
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
        currentJob?.cancel()
        val file = FileUtil.copyUriToCache(uri, this)
        if (file == null) {
            isScanning.value = false
            return
        }
        scanFile(file)
    }

    private fun scanFile(file: File) {
        isScanning.value = true
        currentJob = scope.launch(Dispatchers.IO) {
            Log.d("ApkPatcher", "Starting deep analysis on ${file.name}")
            try {
                ApkAnalyzer.scan(file) { result ->
                    scope.launch(Dispatchers.Main) {
                        results.add(result)
                    }
                }
            } finally {
                withContext(Dispatchers.Main) {
                    isScanning.value = false
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            ApkPatcherTheme {
                ScannerScreen(
                    isScanning = isScanning.value,
                    onPickApk = {
                        isScanning.value = true
                        pickApk.launch("application/vnd.android.package-archive")
                    },
                    results = results,
                    onCancel = {
                        currentJob?.cancel()
                        isScanning.value = false
                        results.clear()
                    }
                )
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        scope.cancel()
    }
}
