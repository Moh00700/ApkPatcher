package com.apkpatcher.ui

import com.apkpatcher.analyzer.AnalysisResult

/**
 * One-tap patch presets: bundle a whole selection intent (plus the
 * findings it covers) into a single chip in the Patch tab.
 *
 * Presets only ever select findings the caller deems auto-patchable
 * ([isPatchable]), never select risky findings (same rule as
 * Select-all), and never touch install-source findings — those stay
 * governed by the Spoof install source master switch.
 */
internal enum class PatchPreset(
    val label: String,
    /** Null means "every patchable type" (EVERYTHING). */
    val types: Set<AnalysisResult.Type>?
) {
    UNLOCK_PREMIUM(
        "Unlock premium",
        setOf(
            AnalysisResult.Type.PREMIUM_CHECK,
            AnalysisResult.Type.BILLING_GATE,
            AnalysisResult.Type.ROOT_GATE,
            AnalysisResult.Type.PREF_GATE,
            AnalysisResult.Type.LICENSE_GATE,
            AnalysisResult.Type.FLAG_TOGGLE,
            AnalysisResult.Type.BRANCH_GATE,
            AnalysisResult.Type.NETWORK_VERIFY,
            AnalysisResult.Type.COROUTINE_GATE,
            AnalysisResult.Type.ENCRYPTED_CONFIG,
            AnalysisResult.Type.WEB_GATE,
            AnalysisResult.Type.HERMES_GATE,
            AnalysisResult.Type.NATIVE_GATE,
            AnalysisResult.Type.RESOURCE_GATE,
            AnalysisResult.Type.UNITY_METADATA,
            AnalysisResult.Type.FLUTTER_SNAPSHOT,
            AnalysisResult.Type.XAMARIN_ASSEMBLY,
            AnalysisResult.Type.GODOT_SCRIPT,
            AnalysisResult.Type.UNREAL_PAK,
            AnalysisResult.Type.LUA_GATE,
            AnalysisResult.Type.PAIRIP_GUARD,
            AnalysisResult.Type.PAIRIP_NATIVE
        )
    ),
    REMOVE_ADS(
        "Remove ads & trackers",
        setOf(
            AnalysisResult.Type.TRACKER_CALL,
            AnalysisResult.Type.PROMOTED_CONTENT
        )
    ),
    BYPASS_PROTECTIONS(
        "Bypass protections",
        setOf(
            AnalysisResult.Type.TAMPER_CHECK,
            AnalysisResult.Type.ROOT_GATE,
            AnalysisResult.Type.LICENSE_GATE,
            AnalysisResult.Type.PAIRIP_GUARD,
            AnalysisResult.Type.PAIRIP_NATIVE
        )
    ),
    EVERYTHING("Everything", null)
}

/**
 * Signatures selected by [preset] over [findings]: patchable per
 * [isPatchable], non-risky, in the preset's type set, and never
 * install-source findings (the spoof switch owns those).
 */
internal fun presetSelection(
    preset: PatchPreset,
    findings: List<AnalysisResult>,
    isPatchable: (AnalysisResult) -> Boolean
): Set<String> = findings.filter { r ->
    !r.risky &&
        r.type != AnalysisResult.Type.INSTALL_SOURCE &&
        (preset.types == null || r.type in preset.types) &&
        isPatchable(r)
}.map { it.methodSignature }.toSet()
