package com.apkpatcher.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.EngineWorkflow

/** Scan duration label: "45s", "1m 05s", … */
internal fun formatScanDuration(elapsedMs: Long): String {
    val totalSeconds = (elapsedMs / 1000).coerceAtLeast(0)
    val minutes = totalSeconds / 60
    val seconds = totalSeconds % 60
    return if (minutes > 0) {
        "${minutes}m ${seconds.toString().padStart(2, '0')}s"
    } else {
        "${seconds}s"
    }
}

/** Short confidence tier shown on result cards. */
internal fun confidenceLabel(confidence: Int): String = when {
    confidence >= HIGH_CONFIDENCE -> "HIGH"
    confidence >= 60 -> "MEDIUM"
    else -> "LOW"
}

/** One short line that explains why this finding matters. */
internal fun findingWhy(r: AnalysisResult): String = when {
    r.thirdParty -> "Third-party SDK class. Manual patch only."
    r.serverEnforced -> "Value can come from the server and may be checked again."
    r.risky -> "Model getter. Forcing it can break companion data."
    r.callerPatchable -> "SDK gate. Patched in the app callers that use it."
    r.patchable -> "Auto-patch can rewrite this gate."
    r.type == AnalysisResult.Type.TAMPER_CHECK -> "Tamper check. Re-signing the APK can trip it."
    else -> "Manual patch steps are included."
}

/**
 * Builds a plain-text summary of one finding for the copy/share sheet.
 */
internal fun copyText(r: AnalysisResult): String = buildString {
    appendLine("${r.type} · ${r.confidence}% · ${r.location}")
    appendLine(r.description)
    if (r.evidence.isNotEmpty()) {
        appendLine("Evidence: " + r.evidence.joinToString("; "))
    }
    r.steps.forEachIndexed { i, s -> appendLine("${i + 1}. $s") }
    if (r.patchHint.isNotBlank()) {
        appendLine("Hint: ${r.patchHint}")
    }
}

/** Plain-text copy of an engine workflow: commands and numbered steps. */
internal fun workflowCopyText(workflow: EngineWorkflow): String = buildString {
    if (workflow.commands.isNotEmpty()) {
        workflow.commands.forEach { appendLine("$ $it") }
        appendLine()
    }
    workflow.steps.forEachIndexed { index, step -> appendLine("${index + 1}. $step") }
}

/**
 * Human-readable size label for a workflow (e.g. Hermes bundle) byte count.
 */
internal fun workflowSizeLabel(bytes: Long): String {
    if (bytes <= 0L) return ""
    val kb = bytes / 1024.0
    return if (kb >= 1024.0) {
        val mb = kb / 1024.0
        val whole = mb.toLong()
        val tenth = ((mb - whole) * 10).toInt().coerceIn(0, 9)
        "$whole.$tenth MB"
    } else {
        "${kb.toLong().coerceAtLeast(1)} KB"
    }
}

/**
 * Pill-shaped badge showing a finding type with its color.
 */
@Composable
internal fun TypeBadge(type: AnalysisResult.Type, color: Color) {
    Box(
        Modifier
            .clip(RoundedCornerShape(50.dp))
            .background(color.copy(alpha = 0.14f))
            .padding(horizontal = 10.dp, vertical = 4.dp)
    ) {
        Text(
            typeLabel(type),
            color = color,
            fontWeight = FontWeight.Normal,
            fontSize = 10.sp,
            letterSpacing = 0.5.sp
        )
    }
}

/**
 * Display label for a finding type.
 */
internal fun typeLabel(type: AnalysisResult.Type): String = when (type) {
    AnalysisResult.Type.PAIRIP_GUARD -> "PAIRIP LICENSE"
    AnalysisResult.Type.PAIRIP_NATIVE -> "PAIRIP NATIVE"
    AnalysisResult.Type.TRACKER_CALL -> "TRACKER / ADS"
    AnalysisResult.Type.INSTALL_SOURCE -> "INSTALL SOURCE"
    AnalysisResult.Type.TAMPER_CHECK -> "TAMPER CHECK"
    AnalysisResult.Type.PROMOTED_CONTENT -> "PROMOTED CONTENT"
    AnalysisResult.Type.ROOT_GATE -> "ROOT GATE"
    AnalysisResult.Type.BILLING_GATE -> "BILLING GATE"
    AnalysisResult.Type.PREF_GATE -> "PREFS GATE"
    AnalysisResult.Type.NETWORK_VERIFY -> "NETWORK CHECK"
    AnalysisResult.Type.FLAG_TOGGLE -> "FLAG TOGGLE"
    AnalysisResult.Type.BRANCH_GATE -> "BRANCH GATE"
    AnalysisResult.Type.OBSCURED_LOGIC -> "OBFUSCATED"
    AnalysisResult.Type.PREMIUM_CHECK -> "PREMIUM CHECK"
    AnalysisResult.Type.LICENSE_GATE -> "LICENSE GATE"
    AnalysisResult.Type.COROUTINE_GATE -> "COROUTINES / FLOW"
    AnalysisResult.Type.ENCRYPTED_CONFIG -> "ENCRYPTED CONFIG"
    AnalysisResult.Type.WEB_GATE -> "WEB / JS GATE"
    AnalysisResult.Type.HERMES_GATE -> "HERMES BYTECODE"
    AnalysisResult.Type.NATIVE_GATE -> "NATIVE GATE"
    AnalysisResult.Type.RESOURCE_GATE -> "PAYWALL COPY"
    AnalysisResult.Type.UNITY_METADATA -> "UNITY METADATA"
    AnalysisResult.Type.FLUTTER_SNAPSHOT -> "FLUTTER DART"
    AnalysisResult.Type.XAMARIN_ASSEMBLY -> "XAMARIN .NET"
    AnalysisResult.Type.GODOT_SCRIPT -> "GODOT PCK"
    AnalysisResult.Type.UNREAL_PAK -> "UNREAL PAK"
    AnalysisResult.Type.LUA_GATE -> "LUA SCRIPT"
    AnalysisResult.Type.TLS_PINNING -> "TLS PINNING"
}

/**
 * Color for a finding type badge.
 */
@Composable
internal fun typeColor(type: AnalysisResult.Type): Color = when (type) {
    AnalysisResult.Type.PAIRIP_GUARD -> purpleColor()
    AnalysisResult.Type.PAIRIP_NATIVE -> indigoColor()
    AnalysisResult.Type.TRACKER_CALL -> blueColor()
    AnalysisResult.Type.INSTALL_SOURCE -> tealColor()
    AnalysisResult.Type.TAMPER_CHECK -> redColor()
    AnalysisResult.Type.PROMOTED_CONTENT -> pinkColor()
    AnalysisResult.Type.ROOT_GATE -> goldColor()
    AnalysisResult.Type.BILLING_GATE -> purpleColor()
    AnalysisResult.Type.PREF_GATE -> tealColor()
    AnalysisResult.Type.NETWORK_VERIFY -> redColor()
    AnalysisResult.Type.FLAG_TOGGLE -> greenColor()
    AnalysisResult.Type.BRANCH_GATE -> blueColor()
    AnalysisResult.Type.OBSCURED_LOGIC -> orangeColor()
    AnalysisResult.Type.PREMIUM_CHECK -> accentColor()
    AnalysisResult.Type.LICENSE_GATE -> blueColor()
    AnalysisResult.Type.COROUTINE_GATE -> tealColor()
    AnalysisResult.Type.ENCRYPTED_CONFIG -> orangeColor()
    AnalysisResult.Type.WEB_GATE -> pinkColor()
    AnalysisResult.Type.HERMES_GATE -> indigoColor()
    AnalysisResult.Type.NATIVE_GATE -> purpleColor()
    AnalysisResult.Type.RESOURCE_GATE -> goldColor()
    AnalysisResult.Type.UNITY_METADATA -> greenColor()
    AnalysisResult.Type.FLUTTER_SNAPSHOT -> blueColor()
    AnalysisResult.Type.XAMARIN_ASSEMBLY -> tealColor()
    AnalysisResult.Type.GODOT_SCRIPT -> orangeColor()
    AnalysisResult.Type.UNREAL_PAK -> limeColor()
    AnalysisResult.Type.LUA_GATE -> indigoColor()
    AnalysisResult.Type.TLS_PINNING -> redColor()
}
