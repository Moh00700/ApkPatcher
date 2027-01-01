package com.apkpatcher.ui

import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.AppProfile

/**
 * True when this finding is pre-checked by default: the analyzer marked it
 * [AnalysisResult.autoSelect] (direct entitlement evidence only) and it is
 * not risky, server-enforced, or governed by the install-source switch.
 * Collateral findings stay unchecked until the user ticks them, applies a
 * preset, or uses Select-all.
 */
internal fun isRecommendedGate(r: AnalysisResult): Boolean =
    r.autoSelect && !r.risky && !r.serverEnforced &&
        r.type != AnalysisResult.Type.INSTALL_SOURCE

/** True when this finding has an auto-patcher that can run for the detected engine. */
internal fun isAutoPatchable(r: AnalysisResult, profile: AppProfile?): Boolean =
    r.patchable && (r.callerPatchable || !r.thirdParty) && (
        r.patchEngine != null ||
            r.type == AnalysisResult.Type.PAIRIP_GUARD ||
            r.type == AnalysisResult.Type.PAIRIP_NATIVE ||
            (profile?.dexPatchable ?: true)
    )

/**
 * Targets for the one-tap "Quick Patch (Recommended)" action: the
 * currently selected auto-patchable findings when there are any
 * (risky ones included only if the user explicitly selected them),
 * otherwise the recommended fallback: every auto-patchable,
 * non-risky finding. Manual-only findings never appear.
 */
internal fun quickPatchFindings(
    results: List<AnalysisResult>,
    profile: AppProfile?,
    isSelected: (AnalysisResult) -> Boolean
): List<AnalysisResult> {
    val chosen = results.filter { isSelected(it) && isAutoPatchable(it, profile) }
    if (chosen.isNotEmpty()) return chosen
    return results.filter { isAutoPatchable(it, profile) && !it.risky }
}

/**
 * Extracts the `` `code` `` segments from a manual-patch step sentence, for
 * copying the actual command instead of the whole prose step. Returns an
 * empty list when the step contains no backtick-quoted segment.
 */
internal fun extractBacktickCommands(text: String): List<String> =
    Regex("`([^`]+)`").findAll(text)
        .map { it.groupValues[1].trim() }
        .filter { it.isNotEmpty() }
        .toList()

/**
 * Target state for a one-tap patch-group toggle: `true` selects the group,
 * `false` clears it.
 *
 * Risky findings are never part of the "all on" calculation (they are excluded
 * from Select-all, so they are normally unselected): counting them made a
 * mixed group permanently incapable of toggling off, because the risky member
 * stayed unselected no matter how often the chip was tapped. A group made up
 * only of risky findings toggles those findings directly.
 */
internal fun groupToggleTarget(
    group: List<AnalysisResult>,
    isChosen: (AnalysisResult) -> Boolean
): Boolean {
    if (group.isEmpty()) return true
    val toggleable = group.filter { !it.risky }
    return if (toggleable.isEmpty()) {
        !group.all(isChosen)
    } else {
        !toggleable.all(isChosen)
    }
}
