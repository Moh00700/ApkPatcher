package com.apkpatcher.ui

import android.content.Intent
import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.apkpatcher.analyzer.ApkInspectionReport
import com.apkpatcher.analyzer.ApkInspector
import com.apkpatcher.analyzer.ApkResourceEntry
import com.apkpatcher.analyzer.ManifestComponent
import com.apkpatcher.analyzer.ManifestPermission
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

@Composable
fun ApkInspectorCard(apkFile: File?, scanKey: Long) {
    val context = LocalContext.current
    val inspection by produceState<Result<ApkInspectionReport>?>(null, apkFile, scanKey) {
        value = if (apkFile == null) null else withContext(Dispatchers.IO) {
            runCatching { ApkInspector.inspect(context.applicationContext, apkFile) }
        }
    }
    var query by remember(apkFile, scanKey) { mutableStateOf("") }
    if (apkFile == null) return

    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Text("MANIFEST & RESOURCE INSPECTOR", color = MaterialTheme.colorScheme.primary,
                fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.1.sp)
            Spacer(Modifier.height(8.dp))
            Text("Compiled manifest, permissions, components and APK archive inventory.",
                color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
            if (inspection == null) {
                Spacer(Modifier.height(14.dp))
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    CircularProgressIndicator()
                    Text("Inspecting APK safely…", fontSize = 13.sp)
                }
            } else if (inspection?.isSuccess != true) {
                Text("Inspection failed: ${inspection?.exceptionOrNull()?.message ?: "Unknown error"}",
                    color = MaterialTheme.colorScheme.error, fontSize = 12.sp)
            } else {
                val data = inspection?.getOrNull() ?: return@Column
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    InspectorMetric("Permissions", data.permissions.size.toString(), Modifier.weight(1f))
                    InspectorMetric("Components", data.components.size.toString(), Modifier.weight(1f))
                    InspectorMetric("Files", data.resources.size.toString(), Modifier.weight(1f))
                }
                Spacer(Modifier.height(10.dp))
                Text(data.packageName ?: "Manifest unavailable",
                    fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                Text("Version ${data.versionName ?: "—"}  ·  min SDK ${data.minSdk ?: "—"}  ·  target SDK ${data.targetSdk ?: "—"}",
                    color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp)
                Spacer(Modifier.height(10.dp))
                Text("SECURITY CONFIGURATION", fontWeight = FontWeight.Bold, fontSize = 11.sp)
                InspectorLine("Debuggable", data.debuggable.toString(), data.debuggable)
                InspectorLine("Backup allowed", data.allowBackup.toString(), data.allowBackup)
                InspectorLine("Cleartext traffic", data.usesCleartextTraffic?.toString() ?: "Unknown",
                    data.usesCleartextTraffic == true)
                val exported = data.components.count { it.exported }
                InspectorLine("Exported components", exported.toString(), exported > 0)
                if (data.warnings.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    data.warnings.forEach { Text("• $it", color = MaterialTheme.colorScheme.error, fontSize = 11.sp) }
                }
                Spacer(Modifier.height(12.dp))
                OutlinedTextField(
                    value = query, onValueChange = { query = it },
                    modifier = Modifier.fillMaxWidth(), singleLine = true,
                    label = { Text("Search permissions, components, resources") },
                    shape = RoundedCornerShape(14.dp)
                )
                Spacer(Modifier.height(8.dp))
                Text("PERMISSIONS", fontWeight = FontWeight.Bold, fontSize = 11.sp)
                val permissions = data.permissions.filter {
                    query.isBlank() || it.name.contains(query, true) || it.explanation.contains(query, true)
                }
                if (permissions.isEmpty()) Text("No matching permissions.", fontSize = 12.sp)
                permissions.take(100).forEach { InspectorPermission(it) }
                if (permissions.size > 100) Text("${permissions.size - 100} more permissions hidden; narrow the search.", fontSize = 11.sp)
                Spacer(Modifier.height(10.dp))
                Text("COMPONENTS", fontWeight = FontWeight.Bold, fontSize = 11.sp)
                val components = data.components.filter {
                    query.isBlank() || it.name.contains(query, true) || it.kind.contains(query, true)
                }
                components.take(100).forEach { InspectorComponent(it) }
                if (components.size > 100) Text("${components.size - 100} more components hidden; narrow the search.", fontSize = 11.sp)
                Spacer(Modifier.height(10.dp))
                Text("RESOURCE & ASSET INVENTORY", fontWeight = FontWeight.Bold, fontSize = 11.sp)
                val resources = data.resources.filter {
                    query.isBlank() || it.path.contains(query, true) || it.category.contains(query, true)
                }
                resources.take(100).forEach { InspectorResource(it) }
                if (resources.size > 100) Text("${resources.size - 100} more entries hidden; narrow the search.", fontSize = 11.sp)
                Spacer(Modifier.height(12.dp))
                OutlinedButton(
                    onClick = {
                        val intent = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, "APK inspection report")
                            putExtra(Intent.EXTRA_TEXT, data.toText())
                        }
                        runCatching { context.startActivity(Intent.createChooser(intent, "Share inspection report")) }
                            .onFailure { Toast.makeText(context, "Unable to share report: ${it.message}", Toast.LENGTH_LONG).show() }
                    },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 46.dp)
                ) { Text("Share inspection report") }
            }
        }
    }
}

@Composable
private fun InspectorMetric(label: String, value: String, modifier: Modifier = Modifier) {
    Column(modifier) {
        Text(value, fontWeight = FontWeight.Bold, fontSize = 17.sp)
        Text(label, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.sp)
    }
}

@Composable
private fun InspectorLine(label: String, value: String, warning: Boolean) {
    Row(Modifier.fillMaxWidth().padding(vertical = 2.dp), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, fontSize = 12.sp)
        Text(value, fontSize = 12.sp, color = if (warning) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
    }
}

@Composable
private fun InspectorPermission(permission: ManifestPermission) {
    Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Text("[${permission.risk}] ${permission.name}", fontSize = 11.sp, fontWeight = FontWeight.Medium)
        Text(permission.explanation, fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun InspectorComponent(component: ManifestComponent) {
    Column(Modifier.fillMaxWidth().padding(vertical = 3.dp)) {
        Text("${component.kind}: ${component.name}", fontSize = 11.sp)
        Text("exported=${component.exported} · permission=${component.permission ?: "none"}",
            fontSize = 10.sp, color = if (component.exported) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun InspectorResource(resource: ApkResourceEntry) {
    Row(Modifier.fillMaxWidth().padding(vertical = 3.dp), horizontalArrangement = Arrangement.SpaceBetween) {
        Text("${resource.category}: ${resource.path}", modifier = Modifier.weight(1f),
            fontSize = 10.sp, maxLines = 2)
        Text("${resource.sizeBytes} B", fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
