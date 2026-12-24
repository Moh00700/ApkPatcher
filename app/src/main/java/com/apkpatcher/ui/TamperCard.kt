package com.apkpatcher.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.apkpatcher.analyzer.TamperRisk

@Composable
fun TamperCard(risks: List<TamperRisk>) {
    if (risks.isEmpty()) return
    var expanded by remember(risks) { mutableStateOf(true) }
    val highest = risks.minByOrNull { severityRank(it.severity) } ?: risks.first()
    val color = severityColor(highest.severity)

    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f)),
        colors = CardDefaults.outlinedCardColors(containerColor = color.copy(alpha = 0.10f))
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth().clickable { expanded = !expanded },
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    if (highest.severity == TamperRisk.Severity.HIGH) {
                        "Tamper risk detected"
                    } else {
                        "Anti-tamper checks found"
                    },
                    color = color,
                    fontWeight = FontWeight.Bold,
                    fontSize = 11.sp,
                    letterSpacing = 0.5.sp
                )
                Spacer(Modifier.weight(1f))
                Text(
                    if (risks.size == 1) "1 check" else "${risks.size} checks",
                    color = color,
                    fontWeight = FontWeight.Bold,
                    fontSize = 10.sp,
                    letterSpacing = 0.5.sp
                )
                Spacer(Modifier.width(6.dp))
                Text(if (expanded) "▲" else "▼", color = color, fontSize = 10.sp)
            }
            Spacer(Modifier.height(6.dp))
            Text(
                "This APK verifies its own signature or environment. The patched APK is re-signed, so these checks may fail.",
                color = MaterialTheme.colorScheme.onSurface,
                fontSize = 12.sp
            )
            if (expanded) {
                risks.forEach { risk ->
                    Spacer(Modifier.height(10.dp))
                    RiskRow(risk)
                }
            }
        }
    }
}

@Composable
private fun RiskRow(risk: TamperRisk) {
    val color = severityColor(risk.severity)
    Column(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(MaterialTheme.colorScheme.surfaceVariant)
            .padding(10.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                Modifier
                    .clip(RoundedCornerShape(12.dp))
                    .background(color.copy(alpha = 0.16f))
                    .padding(horizontal = 6.dp, vertical = 2.dp)
            ) {
                Text(
                    risk.severity.name,
                    color = color,
                    fontWeight = FontWeight.Bold,
                    fontSize = 10.5.sp,
                    letterSpacing = 0.5.sp
                )
            }
            Spacer(Modifier.width(6.dp))
            Text(
                risk.title,
                color = MaterialTheme.colorScheme.onSurface,
                fontWeight = FontWeight.Bold,
                fontSize = 11.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(Modifier.height(3.dp))
        Text(
            risk.location,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            fontFamily = FontFamily.Monospace,
            fontSize = 9.5.sp,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
        Spacer(Modifier.height(4.dp))
        Text(risk.description, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.5.sp)
        if (risk.evidence.isNotEmpty()) {
            Spacer(Modifier.height(4.dp))
            risk.evidence.forEach { line ->
                Text(
                    "• $line",
                    color = color,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 9.5.sp,
                    lineHeight = 13.sp
                )
                Spacer(Modifier.height(2.dp))
            }
        }
        Spacer(Modifier.height(4.dp))
        Text(
            "→ ${risk.recommendation}",
            color = MaterialTheme.colorScheme.onSurface,
            fontSize = 10.5.sp
        )
    }
}

@Composable
fun TamperWarningDialog(
    risks: List<TamperRisk>,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(0.92f),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f)),
            colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(16.dp)) {
                Text(
                    "Anti-tamper warning",
                    color = Red(),
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.sp,
                    letterSpacing = 0.5.sp
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    "${risks.size} high-risk check(s) may block or re-lock the patched APK. The patcher will re-sign it with a different key.",
                    color = MaterialTheme.colorScheme.onSurface,
                    fontSize = 12.sp
                )
                Spacer(Modifier.height(10.dp))
                risks.take(4).forEach { risk ->
                    Row(Modifier.fillMaxWidth().padding(bottom = 6.dp)) {
                        Text("•", color = Red(), fontSize = 12.sp)
                        Spacer(Modifier.width(6.dp))
                        Column(Modifier.weight(1f)) {
                            Text(
                                risk.title,
                                color = MaterialTheme.colorScheme.onSurface,
                                fontWeight = FontWeight.Bold,
                                fontSize = 11.5.sp
                            )
                            Text(
                                risk.location,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 9.5.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
                if (risks.size > 4) {
                    Text(
                        "+${risks.size - 4} more risk(s) in the findings card.",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 10.5.sp
                    )
                }
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextButton(onClick = onDismiss) {
                        Text("Cancel", color = MaterialTheme.colorScheme.onSurfaceVariant, fontWeight = FontWeight.Bold, fontSize = 11.5.sp)
                    }
                    Spacer(Modifier.width(8.dp))
                    Button(
                        onClick = onConfirm,
                        shape = RoundedCornerShape(28.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = Red(),
                            contentColor = Color(0xFF1A0005)
                        )
                    ) {
                        Text("Patch anyway", fontWeight = FontWeight.Bold, fontSize = 11.5.sp)
                    }
                }
            }
        }
    }
}

private fun severityRank(severity: TamperRisk.Severity): Int = when (severity) {
    TamperRisk.Severity.HIGH -> 0
    TamperRisk.Severity.MEDIUM -> 1
    TamperRisk.Severity.LOW -> 2
}

@Composable
private fun severityColor(severity: TamperRisk.Severity): Color = when (severity) {
    TamperRisk.Severity.HIGH -> Red()
    TamperRisk.Severity.MEDIUM -> Orange()
    TamperRisk.Severity.LOW -> Blue()
}
