package com.apkpatcher.ui
import com.apkpatcher.ui.theme.JetBrainsMonoFontFamily

import android.content.ClipData
import android.content.ClipboardManager
import android.widget.Toast
import com.apkpatcher.R

import androidx.compose.ui.res.stringResource

import androidx.compose.foundation.BorderStroke
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.apkpatcher.analyzer.FridaHookGenerator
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
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = color.copy(alpha = 0.10f))
    ) {
        Column(
            Modifier.fillMaxWidth().padding(14.dp)
                .animateContentSize(rememberAppSpring())
        ) {
            val expandStateDesc = stringResource(
                if (expanded) R.string.a11y_expanded else R.string.a11y_collapsed
            )
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
                    .semantics {
                        role = Role.Button
                        stateDescription = expandStateDesc
                    }
                    .clickable { expanded = !expanded },
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    modifier = Modifier.semantics { heading() },
                    text = if (highest.severity == TamperRisk.Severity.HIGH) {
                        "Tamper risk detected"
                    } else {
                        "Anti-tamper checks found"
                    },
                    color = color,
                    fontWeight = FontWeight.Normal,
                    fontSize = 11.sp,
                    letterSpacing = 0.5.sp
                )
                Spacer(Modifier.weight(1f))
                Text(
                    if (risks.size == 1) "1 check" else "${risks.size} checks",
                    color = color,
                    fontWeight = FontWeight.Normal,
                    fontSize = 10.sp,
                    letterSpacing = 0.5.sp
                )
                Spacer(Modifier.width(6.dp))
                ExpandCollapseIcon(expanded = expanded, color = color, modifier = Modifier.size(16.dp))
            }
            Spacer(Modifier.height(6.dp))
            Text(
                stringResource(R.string.tamper_intro),
                color = MaterialTheme.colorScheme.onSurface,
                fontSize = 12.sp
            )
            if (expanded) {
                risks.forEach { risk ->
                    Spacer(Modifier.height(10.dp))
                    RiskRow(risk)
                }
                val context = LocalContext.current
                Spacer(Modifier.height(4.dp))
                TextButton(onClick = {
                    val clipboard =
                        context.getSystemService(ClipboardManager::class.java)
                    clipboard?.setPrimaryClip(
                        ClipData.newPlainText(
                            "ApkPatcher Frida tamper bypass",
                            FridaHookGenerator.forTamperRisks(risks)
                        )
                    )
                    Toast.makeText(
                        context,
                        "Frida tamper bypass script copied",
                        Toast.LENGTH_SHORT
                    ).show()
                }) {
                    Text(
                        "Copy Frida tamper bypass",
                        color = color,
                        fontWeight = FontWeight.Normal,
                        fontSize = 11.5.sp
                    )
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
                    fontWeight = FontWeight.Normal,
                    fontSize = 10.5.sp,
                    letterSpacing = 0.5.sp
                )
            }
            Spacer(Modifier.width(6.dp))
            Text(
                risk.title,
                color = MaterialTheme.colorScheme.onSurface,
                fontWeight = FontWeight.Normal,
                fontSize = 11.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(Modifier.height(3.dp))
        Text(
            risk.location,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            fontFamily = JetBrainsMonoFontFamily,
            fontSize = 10.5.sp,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
        Spacer(Modifier.height(4.dp))
        Text(risk.description, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 10.5.sp)
        if (risk.evidence.isNotEmpty()) {
            Spacer(Modifier.height(4.dp))
            risk.evidence.forEach { line ->
                Text(
                    stringResource(R.string.tamper_bullet_line, line),
                    color = color,
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 10.5.sp,
                    lineHeight = 13.sp
                )
                Spacer(Modifier.height(2.dp))
            }
        }
        Spacer(Modifier.height(4.dp))
        Text(
            stringResource(R.string.tamper_recommendation_line, risk.recommendation),
            color = MaterialTheme.colorScheme.onSurface,
            fontSize = 10.5.sp
        )
    }
}

/**
 * Explains, before patching, that some findings likely come from the app's
 * server rather than on-device code — so local patches unlock on-device
 * features while server-metered ones (subscription label, AI credits,
 * quotas) may stay locked no matter what is patched.
 */
@Composable
fun ServerGateCard(serverCount: Int) {
    val color = orangeColor()
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = color.copy(alpha = 0.10f))
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Text(
                stringResource(R.string.tamper_server_checked),
                color = color,
                fontWeight = FontWeight.Normal,
                fontSize = 11.sp,
                letterSpacing = 0.5.sp
            )
            Spacer(Modifier.height(6.dp))
            Text(
                if (serverCount == 1) {
                    "1 finding appears to come from the app's servers (account tier, credits or quotas)."
                } else {
                    "$serverCount findings appear to come from the app's servers (account tier, credits or quotas)."
                },
                color = MaterialTheme.colorScheme.onSurface,
                fontSize = 12.5.sp,
                lineHeight = 17.sp
            )
            Spacer(Modifier.height(4.dp))
            Text(
                stringResource(R.string.tamper_local_note),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 12.sp,
                lineHeight = 17.sp
            )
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
    TamperRisk.Severity.HIGH -> redColor()
    TamperRisk.Severity.MEDIUM -> orangeColor()
    TamperRisk.Severity.LOW -> blueColor()
}
