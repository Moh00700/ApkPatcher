package com.apkpatcher.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import com.apkpatcher.R
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Visual risk summary for a scan: an overall level plus a segmented bar
 * showing where the risk signals come from (signature checks, integrity
 * checks, server-enforced findings, risky getters, manual-only SDK
 * findings, PairIP guards). Pure aggregation lives in [riskSummary].
 */
@Composable
fun RiskSummaryCard(summary: RiskSummary) {
    val scheme = MaterialTheme.colorScheme
    val levelColor = when (summary.level) {
        RiskLevel.HIGH -> redColor()
        RiskLevel.MEDIUM -> orangeColor()
        RiskLevel.LOW -> greenColor()
    }
    val segments = listOf(
        stringResource(R.string.risk_signature_checks) to summary.signatureChecks,
        stringResource(R.string.risk_integrity_checks) to summary.integrityChecks,
        stringResource(R.string.risk_server_enforced) to summary.serverEnforced,
        stringResource(R.string.risk_risky_getters) to summary.riskyGetters,
        stringResource(R.string.risk_manual_only_sdk) to summary.manualOnlySdk,
        stringResource(R.string.risk_pairip_guards) to summary.pairIpGuards
    )
    val segmentColors = listOf(
        redColor(), purpleColor(), orangeColor(),
        goldColor(), blueColor(), tealColor()
    )
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, scheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    stringResource(R.string.risk_summary),
                    modifier = Modifier.semantics { heading() },
                    color = scheme.onSurfaceVariant,
                    fontWeight = FontWeight.Normal,
                    fontSize = 12.sp,
                    letterSpacing = 1.sp
                )
                Spacer(Modifier.weight(1f))
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(50.dp))
                        .background(levelColor.copy(alpha = 0.16f))
                        .padding(horizontal = 10.dp, vertical = 4.dp)
                ) {
                    Text(
                        summary.level.name,
                        color = levelColor,
                        fontWeight = FontWeight.Normal,
                        fontSize = 11.sp,
                        letterSpacing = 1.sp
                    )
                }
            }
            Spacer(Modifier.height(10.dp))
            // Segmented bar: each segment's width is its share of all
            // risk signals; an all-clear scan shows an empty track.
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(8.dp)
                    .clip(RoundedCornerShape(50.dp))
                    .background(scheme.surfaceVariant)
            ) {
                if (summary.total > 0) {
                    segments.forEachIndexed { index, (_, count) ->
                        if (count > 0) {
                            Box(
                                Modifier
                                    .weight(count.toFloat())
                                    .height(8.dp)
                                    .background(segmentColors[index])
                            )
                        }
                    }
                }
            }
            Spacer(Modifier.height(10.dp))
            segments.forEachIndexed { index, (label, count) ->
                Row(
                    modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        Modifier
                            .size(8.dp)
                            .clip(CircleShape)
                            .background(
                                if (count > 0) segmentColors[index]
                                else scheme.onSurfaceVariant.copy(alpha = 0.35f)
                            )
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        label,
                        color = scheme.onSurface,
                        fontSize = 12.5.sp,
                        modifier = Modifier.weight(1f)
                    )
                    Text(
                        count.toString(),
                        color = scheme.onSurfaceVariant,
                        fontWeight = FontWeight.Normal,
                        fontSize = 12.5.sp
                    )
                }
            }
            if (summary.total == 0) {
                Spacer(Modifier.height(4.dp))
                Text(
                    stringResource(R.string.risk_none_detected),
                    color = scheme.onSurfaceVariant,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp
                )
            }
        }
    }
}
