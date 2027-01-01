package com.apkpatcher.ui

import android.content.Intent
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.apkpatcher.analyzer.AnalysisResult

/**
 * Read-only browser over DEX-backed findings emitted by the analyzer.
 *
 * The current analysis pipeline intentionally does not retain the source APK
 * or a complete class-def inventory in UI state. This explorer therefore
 * exposes only class/method metadata already present in findings; it never
 * implies that an unreported class is absent from the APK.
 */
@Composable
internal fun DexExplorerCard(results: List<AnalysisResult>) {
    val context = LocalContext.current
    var expanded by remember(results) { mutableStateOf(false) }
    var query by remember(results) { mutableStateOf("") }

    val dexFindings = remember(results) {
        results.filter {
            it.className.isNotBlank() || it.methodSignature.isNotBlank() ||
                it.location.contains("L") && it.location.contains(";")
        }
    }
    val classes = remember(dexFindings) {
        dexFindings.mapNotNull { result ->
            result.className.takeIf(String::isNotBlank)
                ?: result.methodSignature.substringBefore("->")
                    .takeIf { it.startsWith("L") && it.endsWith(";") }
                ?: result.location.substringBefore("->")
                    .takeIf { it.startsWith("L") && it.endsWith(";") }
        }.distinct().sorted()
    }
    val visible = remember(dexFindings, query) {
        dexFindings.filter { result ->
            query.isBlank() ||
                result.className.contains(query, true) ||
                result.methodSignature.contains(query, true) ||
                result.method.contains(query, true) ||
                result.location.contains(query, true) ||
                result.description.contains(query, true)
        }.take(250)
    }

    OutlinedCard(
        modifier = Modifier.fillMaxWidth().animateContentSize(),
        shape = RoundedCornerShape(22.dp),
        border = androidx.compose.foundation.BorderStroke(
            1.dp, MaterialTheme.colorScheme.outlineVariant
        ),
        colors = CardDefaults.outlinedCardColors(
            containerColor = MaterialTheme.colorScheme.surface
        )
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Column(Modifier.weight(1f)) {
                    Text("DEX explorer", style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold)
                    Text(
                        "${classes.size} classes · ${dexFindings.size} indexed findings",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                TextButton(onClick = { expanded = !expanded }) {
                    Text(if (expanded) "Collapse" else "Explore")
                }
            }
            if (expanded) {
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text("Search class, method or finding") },
                    shape = RoundedCornerShape(14.dp)
                )
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(
                        enabled = dexFindings.isNotEmpty(),
                        onClick = {
                            val report = buildString {
                                appendLine("APK Patcher — DEX findings inventory")
                                appendLine("Classes represented: ${classes.size}")
                                appendLine("Indexed findings: ${dexFindings.size}")
                                appendLine()
                                dexFindings.forEach { finding ->
                                    appendLine("Class: ${finding.className.ifBlank { "Unknown" }}")
                                    appendLine("Method: ${finding.methodSignature.ifBlank { finding.method }}")
                                    appendLine("Location: ${finding.location}")
                                    appendLine("Confidence: ${finding.confidence}%")
                                    appendLine("Description: ${finding.description}")
                                    appendLine()
                                }
                                appendLine("Note: this report contains analyzer findings, not a complete DEX dump.")
                            }
                            val send = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_SUBJECT, "APK Patcher DEX findings")
                                putExtra(Intent.EXTRA_TEXT, report)
                            }
                            context.startActivity(Intent.createChooser(send, "Export DEX report"))
                        }
                    ) { Text("Export report") }
                    TextButton(onClick = { query = "" }, enabled = query.isNotEmpty()) {
                        Text("Clear search")
                    }
                }
                if (dexFindings.isEmpty()) {
                    Text(
                        "No DEX-backed findings were recorded for this scan. This does not mean the APK contains no DEX classes.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else if (visible.isEmpty()) {
                    Text("No matching findings.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                } else {
                    visible.forEach { finding ->
                        Column(
                            Modifier.fillMaxWidth().padding(vertical = 7.dp)
                        ) {
                            Text(
                                finding.className.ifBlank { finding.location.substringBefore("->").ifBlank { "Class not identified" } },
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                finding.methodSignature.ifBlank { finding.method },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.primary,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                "${finding.confidence}% confidence · ${finding.description}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 3,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    if (dexFindings.size > 250) {
                        Text(
                            "Showing up to 250 findings. Export the report for the complete indexed set.",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}
