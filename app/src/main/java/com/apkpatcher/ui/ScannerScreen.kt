package com.apkpatcher.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.apkpatcher.analyzer.AnalysisResult
import kotlinx.coroutines.delay

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScannerScreen(
    isScanning: Boolean,
    onPickApk: () -> Unit,
    results: List<AnalysisResult>,
    onCancel: () -> Unit
) {
    var progress by remember { mutableStateOf(0f) }

    LaunchedEffect(isScanning, results.size) {
        if (isScanning) {
            while (true) {
                progress = ((results.size % 10) + 1) / 10f
                delay(250)
            }
        } else {
            progress = 0f
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("ApkPatcher") },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = Color.Transparent)
            )
        },
        containerColor = Color(0xFF0A0E17)
    ) { padding ->
        Column(modifier = Modifier.fillMaxSize().padding(padding).padding(16.dp)) {
            if (results.isEmpty() && !isScanning) {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text("DEEP BYTECODE SCANNER", fontWeight = FontWeight.Bold, fontSize = 24.sp, color = MaterialTheme.colorScheme.primary)
                        Spacer(modifier = Modifier.height(12.dp))
                        Text("Select APK to trace premium gates, obfuscated checks, and network validations.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(modifier = Modifier.height(24.dp))
                        Button(onClick = onPickApk) { Text("SELECT TARGET APK") }
                    }
                }
            } else {
                if (isScanning) {
                    LinearProgressIndicator(progress = { progress }, modifier = Modifier.fillMaxWidth())
                    Text("Analyzing control flow...", modifier = Modifier.padding(top = 8.dp), color = MaterialTheme.colorScheme.primary)
                    Spacer(modifier = Modifier.height(12.dp))
                }

                Text(
                    if (isScanning) "SCANNING: ${results.size} FINDINGS SO FAR" else "SCAN COMPLETE: ${results.size} FINDINGS",
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.tertiary
                )
                Spacer(modifier = Modifier.height(12.dp))
                LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.weight(1f)) {
                    items(results) { r ->
                        ScanResultCard(r)
                    }
                }
                Spacer(modifier = Modifier.height(16.dp))
                Button(onClick = onCancel, modifier = Modifier.fillMaxWidth()) {
                    Text(if (isScanning) "CANCEL SCAN" else "CLEAR & SCAN NEW")
                }
            }
        }
    }
}

@Composable
private fun ScanResultCard(r: AnalysisResult) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF121621)),
        shape = MaterialTheme.shapes.medium
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                val typeColor = when (r.type) {
                    AnalysisResult.Type.ROOT_GATE -> Color(0xFFFFD600)
                    AnalysisResult.Type.NETWORK_VERIFY -> Color(0xFFFF1744)
                    AnalysisResult.Type.OBSCURED_LOGIC -> Color(0xFFFF9100)
                    AnalysisResult.Type.FLAG_TOGGLE -> Color(0xFF00E676)
                    AnalysisResult.Type.BRANCH_GATE -> Color(0xFF2979FF)
                    else -> MaterialTheme.colorScheme.primary
                }
                Text(r.type.name, color = typeColor, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                Text("${r.confidence}% MATCH", color = typeColor, fontWeight = FontWeight.Medium)
            }
            Spacer(modifier = Modifier.height(6.dp))
            Text(r.location, fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(modifier = Modifier.height(4.dp))
            Text(r.description, fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurface)
            Spacer(modifier = Modifier.height(4.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(MaterialTheme.shapes.small)
                    .background(brush = Brush.horizontalGradient(listOf(Color(0x1A00E5FF), Color.Transparent)))
            ) {
                Text(r.patchHint, modifier = Modifier.padding(8.dp), fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = Color(0xFF00E5FF))
            }
        }
    }
}
