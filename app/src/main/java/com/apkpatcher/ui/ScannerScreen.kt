package com.apkpatcher.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.apkpatcher.analyzer.AnalysisResult
import kotlinx.coroutines.delay
import java.util.concurrent.CopyOnWriteArrayList

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScannerScreen(
    onPickApk: () -> Unit,
    results: CopyOnWriteArrayList<AnalysisResult>,
    onCancel: () -> Unit
) {
    var isScanning by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf(0f) }

    androidx.compose.runtime.LaunchedEffect(results.size) {
        if (results.isNotEmpty()) isScanning = false
        if (isScanning) {
            delay(100)
            progress = (results.size % 10) * 10f
        }
    }

    androidx.compose.material3.Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("ApkPatcher") },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = Color.Transparent)
            )
        },
        containerColor = Color(0xFF0A0E17)
    ) { padding ->
        Column(modifier = Modifier.fillMaxSize().padding(padding).padding(16.dp)) {
            if (results.isEmpty()) {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text("DEEP BYTECODE SCANNER", fontWeight = FontWeight.Bold, fontSize = 24.sp, color = MaterialTheme.colorScheme.primary)
                        androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(12.dp))
                        Text("Select APK to trace premium gates, obfuscated checks, and network validations.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                        androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(24.dp))
                        Button(onClick = { isScanning = true; onPickApk() }) { Text("SELECT TARGET APK") }
                    }
                }
            } else if (isScanning) {
                LinearProgressIndicator(progress = { progress / 100f }, modifier = Modifier.fillMaxWidth())
                Text("Analyzing control flow...", modifier = Modifier.padding(top = 8.dp), color = MaterialTheme.colorScheme.primary)
            } else {
                Text("SCAN COMPLETE: ${results.size} FINDINGS", fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.tertiary)
                androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(12.dp))
                LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    items(results) { r ->
                        ScanResultCard(r)
                    }
                }
                androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(16.dp))
                Button(onClick = onCancel, modifier = Modifier.fillMaxWidth()) { Text("CLEAR & SCAN NEW") }
            }
        }
    }
}

@Composable
private fun ScanResultCard(r: AnalysisResult) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = androidx.compose.material3.CardDefaults.cardColors(containerColor = Color(0xFF121621)),
        shape = MaterialTheme.shapes.medium
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            androidx.compose.foundation.layout.Row(verticalAlignment = Alignment.CenterVertically) {
                val typeColor = when (r.type) {
                    AnalysisResult.Type.NETWORK_VERIFY -> Color(0xFFFF1744)
                    AnalysisResult.Type.OBSCURED_LOGIC -> Color(0xFFFF9100)
                    AnalysisResult.Type.FLAG_TOGGLE -> Color(0xFF00E676)
                    AnalysisResult.Type.BRANCH_GATE -> Color(0xFF2979FF)
                    else -> MaterialTheme.colorScheme.primary
                }
                Text(r.type.name, color = typeColor, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                Text("${r.confidence}% MATCH", color = typeColor, fontWeight = FontWeight.Medium)
            }
            androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(6.dp))
            Text(r.location, fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(4.dp))
            Text(r.description, fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurface)
            androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(4.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(36.dp)
                    .clip(MaterialTheme.shapes.small)
                    .background(brush = Brush.horizontalGradient(listOf(Color(0x1A00E5FF), Color.Transparent)))
            ) {
                Text(r.patchHint, modifier = Modifier.padding(8.dp), fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = Color(0xFF00E5FF))
            }
        }
    }
}
