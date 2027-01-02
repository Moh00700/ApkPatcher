package com.apkpatcher.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.ui.draw.clip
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
import com.apkpatcher.analyzer.SecurityFinding
import com.apkpatcher.analyzer.SecurityIntelligence
import com.apkpatcher.analyzer.SecuritySeverity
import co@Composable
fun ApkInspectorCard(apkFile: File?, scanKey: Long) {
    val context = LocalContext.current

    val inspection by produceState<Result<ApkInspectionReport>?>(null, apkFile, scanKey) {
        value = if (apkFile == null) null else withContext(Dispatchers.IO) {
            runCatching {
                ApkInspector.inspect(context.applicationContext, apkFile)
            }
        }
    }

    val securityScan by produceState<Result<List<SecurityFinding>>?>(
        null, apkFile, scanKey, inspection
    ) {
        val report = inspection?.getOrNull()
        value = if (apkFile == null || report == null) {
            null
        } else {
            withContext(Dispatchers.IO) {
                runCatching { SecurityIntelligence.inspect(apkFile, report) }
            }
        }
    }

    var query by remember(apkFile, scanKey) { mutableStateOf("") }
    var selectedSection by remember(apkFile, scanKey) {
        mutableStateOf("Overview")
    }

    if (apkFile == null) return

    val scheme = MaterialTheme.colorScheme
    val sections = listOf(
        "Overview", "Security", "Permissions", "Components", "Files"
    )

    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = androidx.compose.foundation.BorderStroke(
            1.dp, scheme.outlineVariant
        ),
        colors = CardDefaults.outlinedCardColors(
            containerColor = scheme.surface
        )
    ) {
        Column(
            Modifier.fillMaxWidth().padding(16.dp)
        ) {
            Text(
                "APK INSPECTION WORKSPACE",
                color = scheme.primary,
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 1.3.sp
            )

            Spacer(Modifier.height(5.dp))

            Text(
                "Package intelligence",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold
            )

            Text(
                "Explore the manifest, security posture and archive contents.",
                color = scheme.onSurfaceVariant,
                fontSize = 12.sp,
                lineHeight = 18.sp
            )

            Spacer(Modifier.height(14.dp))

            when {
                inspection == null -> {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.height(22.dp),
                            strokeWidth = 2.dp
                        )
                        Text("Inspecting APK safely…", fontSize = 13.sp)
                    }
                }

                inspection?.isSuccess != true -> {
                    Text(
                        "Inspection failed: ${
                            inspection?.exceptionOrNull()?.message
                                ?: "Unknown error"
                        }",
                        color = scheme.error,
                        fontSize = 12.sp
                    )
                }

                else -> {
                    val data = inspection?.getOrNull() ?: return@Column
                    val findings = securityScan?.getOrNull().orEmpty()
                    val highCount = findings.count {
                        it.severity == SecuritySeverity.HIGH
                    }
                    val mediumCount = findings.count {
                        it.severity == SecuritySeverity.MEDIUM
                    }
                    val exportedCount = data.components.count { it.exported }

                    // Package identity
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(18.dp))
                            .background(scheme.surfaceVariant.copy(alpha = 0.48f))
                            .padding(14.dp)
                    ) {
                        Text(
                            data.packageName ?: "Manifest unavailable",
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.sp
                        )

                        Spacer(Modifier.height(4.dp))

                        Text(
                            "Version ${data.versionName ?: "—"}  ·  " +
                                "min SDK ${data.minSdk ?: "—"}  ·  " +
                                "target SDK ${data.targetSdk ?: "—"}",
                            color = scheme.onSurfaceVariant,
                            fontSize = 10.5.sp
                        )

                        Spacer(Modifier.height(12.dp))

                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            InspectorMetric(
                                "Permissions",
                                data.permissions.size.toString(),
                                Modifier.weight(1f)
                            )
                            InspectorMetric(
                                "Components",
                                data.components.size.toString(),
                                Modifier.weight(1f)
                            )
                            InspectorMetric(
                                "Files",
                                data.resources.size.toString(),
                                Modifier.weight(1f)
                            )
                        }
                    }

                    Spacer(Modifier.height(14.dp))

                    // Workspace navigation
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(7.dp)
                    ) {
                        sections.forEach { section ->
                            val selected = selectedSection == section

                            Text(
                                text = section,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(50.dp))
                                    .background(
                                        if (selected) scheme.primary
                                        else scheme.surfaceVariant.copy(alpha = 0.55f)
                                    )
                                    .clickable {
                                        selectedSection = section
                                        query = ""
                                    }
                                    .padding(
                                        horizontal = 14.dp,
                                        vertical = 10.dp
                                    ),
                                color = if (selected) scheme.onPrimary
                                    else scheme.onSurfaceVariant,
                                fontSize = 11.5.sp,
                                fontWeight = if (selected) FontWeight.Bold
                                    else FontWeight.Medium
                            )
                        }
                    }

                    Spacer(Modifier.height(14.dp))

                    if (
                        selectedSection == "Permissions" ||
                        selectedSection == "Components" ||
                        selectedSection == "Files"
                    ) {
                        OutlinedTextField(
                            value = query,
                            onValueChange = { query = it },
                            modifier = Modifier.fillMaxWidth(),
                            singleLine = true,
                            label = {
                                Text("Search $selectedSection")
                            },
                            shape = RoundedCornerShape(14.dp)
                        )
                        Spacer(Modifier.height(12.dp))
                    }

                    when (selectedSection) {
                        "Overview" -> {
                            Text(
                                "SECURITY CONFIGURATION",
                                color = scheme.primary,
                                fontWeight = FontWeight.Bold,
                                fontSize = 10.sp,
                                letterSpacing = 1.sp
                            )

                            Spacer(Modifier.height(8.dp))

                            InspectorLine(
                                "Debuggable",
                                data.debuggable.toString(),
                                data.debuggable
                            )
                            InspectorLine(
                                "Backup allowed",
                                data.allowBackup.toString(),
                                data.allowBackup
                            )
                            InspectorLine(
                                "Cleartext traffic",
                                data.usesCleartextTraffic?.toString() ?: "Unknown",
                                data.usesCleartextTraffic == true
                            )
                            InspectorLine(
                                "Exported components",
                                exportedCount.toString(),
                                exportedCount > 0
                            )

                            Spacer(Modifier.height(14.dp))

                            Text(
                                "SECURITY SUMMARY",
                                color = scheme.primary,
                                fontWeight = FontWeight.Bold,
                                fontSize = 10.sp,
                                letterSpacing = 1.sp
                            )

                            Spacer(Modifier.height(8.dp))

                            when {
                                securityScan == null -> {
                                    Text(
                                        "Security analysis is running…",
                                        color = scheme.onSurfaceVariant,
                                        fontSize = 12.sp
                                    )
                                }

                                securityScan?.isFailure == true -> {
                                    Text(
                                        "Security analysis could not be completed.",
                                        color = scheme.error,
                                        fontSize = 12.sp
                                    )
                                }

                                else -> {
                                    Row(
                                        horizontalArrangement =
                                            Arrangement.spacedBy(8.dp)
                                    ) {
                                        InspectorMetric(
                                            "High",
                                            highCount.toString(),
                                            Modifier.weight(1f)
                                        )
                                        InspectorMetric(
                                            "Medium",
                                            mediumCount.toString(),
                                            Modifier.weight(1f)
                                        )
                                        InspectorMetric(
                                            "Total",
                                            findings.size.toString(),
                                            Modifier.weight(1f)
                                        )
                                    }

                                    Spacer(Modifier.height(6.dp))

                                    Text(
                                        "These are heuristic indicators, not a malware verdict.",
                                        color = scheme.onSurfaceVariant,
                                        fontSize = 10.5.sp
                                    )
                                }
                            }

                            if (data.warnings.isNotEmpty()) {
                                Spacer(Modifier.height(14.dp))
                                Text(
                                    "INSPECTION WARNINGS",
                                    color = scheme.error,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 10.sp
                                )
                                data.warnings.forEach {
                                    Text(
                                        "• $it",
                                        color = scheme.error,
                                        fontSize = 11.sp,
                                        modifier = Modifier.padding(top = 4.dp)
                                    )
                                }
                            }
                        }

                        "Security" -> {
                            Text(
                                "SECURITY INTELLIGENCE",
                                color = scheme.primary,
                                fontWeight = FontWeight.Bold,
                                fontSize = 10.sp,
                                letterSpacing = 1.sp
                            )

                            Spacer(Modifier.height(8.dp))

                            when {
                                securityScan == null -> {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement =
                                            Arrangement.spacedBy(8.dp)
                                    ) {
                                        CircularProgressIndicator(
                                            modifier = Modifier.height(18.dp),
                                            strokeWidth = 2.dp
                                        )
                                        Text(
                                            "Analyzing security indicators…",
                                            fontSize = 12.sp
                                        )
                                    }
                                }

                                securityScan?.isFailure == true -> {
                                    Text(
                                        "Security checks could not be completed.",
                                        color = scheme.error,
                                        fontSize = 12.sp
                                    )
                                }

                                findings.isEmpty() -> {
                                    Text(
                                        "No indicators detected within the scanner's checks and limits.",
                                        color = scheme.onSurfaceVariant,
                                        fontSize = 12.sp
                                    )
                                }

                                else -> {
                                    Text(
                                        "${findings.size} potential finding(s)",
                                        fontWeight = FontWeight.SemiBold,
                                        fontSize = 13.sp
                                    )
                                    Spacer(Modifier.height(8.dp))
                                    findings.forEach {
                                        SecurityFindingRow(it)
                                    }
                                }
                            }
                        }

                        "Permissions" -> {
                            val filtered = data.permissions.filter {
                                query.isBlank() ||
                                    it.name.contains(query, true) ||
                                    it.explanation.contains(query, true) ||
                                    it.risk.contains(query, true)
                            }

                            Text(
                                "${filtered.size} permission(s)",
                                color = scheme.onSurfaceVariant,
                                fontSize = 11.sp
                            )

                            Spacer(Modifier.height(6.dp))

                            if (filtered.isEmpty()) {
                                Text("No matching permissions.", fontSize = 12.sp)
                            } else {
                                filtered.take(150).forEach {
                                    InspectorPermission(it)
                                }
                            }

                            if (filtered.size > 150) {
                                Text(
                                    "${filtered.size - 150} more hidden. Refine your search.",
                                    color = scheme.onSurfaceVariant,
                                    fontSize = 10.sp
                                )
                            }
                        }

                        "Components" -> {
                            val filtered = data.components.filter {
                                query.isBlank() ||
                                    it.name.contains(query, true) ||
                                    it.kind.contains(query, true) ||
                                    (it.permission?.contains(query, true) == true)
                            }

                            Text(
                                "${filtered.size} component(s) · $exportedCount exported",
                                color = scheme.onSurfaceVariant,
                                fontSize = 11.sp
                            )

                            Spacer(Modifier.height(6.dp))

                            if (filtered.isEmpty()) {
                                Text("No matching components.", fontSize = 12.sp)
                            } else {
                                filtered.take(150).forEach {
                                    InspectorComponent(it)
                                }
                            }

                            if (filtered.size > 150) {
                                Text(
                                    "${filtered.size - 150} more hidden. Refine your search.",
                                    color = scheme.onSurfaceVariant,
                                    fontSize = 10.sp
                                )
                            }
                        }

                        "Files" -> {
                            val filtered = data.resources.filter {
                                query.isBlank() ||
                                    it.path.contains(query, true) ||
                                    it.category.contains(query, true)
                            }

                            Text(
                                "${filtered.size} archive entr(y/ies)",
                                color = scheme.onSurfaceVariant,
                                fontSize = 11.sp
                            )

                            Spacer(Modifier.height(6.dp))

                            if (filtered.isEmpty()) {
                                Text("No matching files.", fontSize = 12.sp)
                            } else {
                                filtered.take(150).forEach {
                                    InspectorResource(it)
                                }
                            }

                            if (filtered.size > 150) {
                                Text(
                                    "${filtered.size - 150} more hidden. Refine your search.",
                                    color = scheme.onSurfaceVariant,
                                    fontSize = 10.sp
                                )
                            }
                        }
                    }

                    Spacer(Modifier.height(16.dp))

                    OutlinedButton(
                        onClick = {
                            val intent = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(
                                    Intent.EXTRA_SUBJECT,
                                    "APK inspection report"
                                )
                                putExtra(
                                    Intent.EXTRA_TEXT,
                                    data.toText() +
                                        "\n\nSECURITY INTELLIGENCE\n" +
                                        (
                                            securityScan?.getOrNull()
                                                ?.joinToString("\n\n") {
                                                    "${it.severity}: ${it.title}\n" +
                                                        "${it.evidence}\n" +
                                                        "Recommendation: ${it.recommendation}"
                                                } ?: "Security scan unavailable."
                                        )
                                )
                            }

                            runCatching {
                                context.startActivity(
                                    Intent.createChooser(
                                        intent,
                                        "Share inspection report"
                                    )
                                )
                            }.onFailure {
                                Toast.makeText(
                                    context,
                                    "Unable to share report: ${it.message}",
                                    Toast.LENGTH_LONG
                                ).show()
                            }
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Text("Share inspection report")
                    }
                }
            }
        }
    }
}

@Composable
private fun SecurityFindingRow(finding: SecurityFinding) {
    val scheme = MaterialTheme.colorScheme

    val severityColor = when (finding.severity) {
        SecuritySeverity.HIGH -> scheme.error
        SecuritySeverity.MEDIUM -> scheme.tertiary
        SecuritySeverity.LOW -> scheme.secondary
    }

    OutlinedCard(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        shape = RoundedCornerShape(15.dp),
        border = androidx.compose.foundation.BorderStroke(
            1.dp, severityColor.copy(alpha = 0.35f)
        ),
        colors = CardDefaults.outlinedCardColors(
            containerColor = scheme.surface
        )
    ) {
        Column(
            Modifier.fillMaxWidth().padding(12.dp)
        ) {
            Text(
                "${finding.severity}  ·  ${finding.title}",
                color = severityColor,
                fontWeight = FontWeight.Bold,
                fontSize = 12.sp
            )

            Spacer(Modifier.height(5.dp))

            Text(
                finding.evidence,
                color = scheme.onSurfaceVariant,
                fontSize = 11.sp,
                lineHeight = 16.sp
            )

            Spacer(Modifier.height(7.dp))

            Text(
                "RECOMMENDATION",
                color = scheme.primary,
                fontWeight = FontWeight.Bold,
                fontSize = 9.sp,
                letterSpacing = 0.8.sp
            )

            Text(
                finding.recommendation,
                color = scheme.onSurface,
                fontSize = 11.sp,
                lineHeight = 16.sp
            )
        }
    }
}r,
            style = MaterialTheme.typography.labelLarge
        )
        Text(finding.evidence, fontSize = 11.sp)
        Text(
            "Recommendation: ${finding.recommendation}",
            fontSize = 11.sp
        )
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
