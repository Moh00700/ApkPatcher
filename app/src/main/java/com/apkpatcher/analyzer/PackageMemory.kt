package com.apkpatcher.analyzer

/**
 * Per-package learning memory: how often each finding signature was
 * actually applied (or skipped) for a given app package in earlier
 * patch runs on this device.
 *
 * Learning is deliberately conservative:
 *  - confidence moves by at most [PackageMemoryLogic.MAX_ADJUST] points,
 *    and the adjustment is spelled out in the score breakdown;
 *  - only signatures the user previously *applied* become pre-checked,
 *    and only when every existing safety gate still passes (not risky,
 *    not server-enforced, not third-party manual-only, not an install
 *    source check, not a UI "show" predicate);
 *  - signatures skipped more often than applied are forced unchecked.
 *
 * The memory is stored on-device only (SharedPreferences JSON) and can be
 * forgotten from Settings.
 */
@kotlinx.serialization.Serializable
data class PackageMemoryEntry(
    val applied: MutableMap<String, Int> = mutableMapOf(),
    val skipped: MutableMap<String, Int> = mutableMapOf()
)

object PackageMemoryLogic {
    const val MAX_COUNT = 5
    const val PER_EVENT = 6
    const val MAX_ADJUST = 18

    /** Net confidence adjustment for [applied] vs [skipped] prior outcomes. */
    fun adjustment(applied: Int, skipped: Int): Int =
        (PER_EVENT * applied - PER_EVENT * skipped).coerceIn(-MAX_ADJUST, MAX_ADJUST)

    fun record(entry: PackageMemoryEntry, applied: Collection<String>, skipped: Collection<String>) {
        for (sig in applied) {
            entry.applied[sig] = ((entry.applied[sig] ?: 0) + 1).coerceAtMost(MAX_COUNT)
        }
        for (sig in skipped) {
            entry.skipped[sig] = ((entry.skipped[sig] ?: 0) + 1).coerceAtMost(MAX_COUNT)
        }
    }

    /**
     * Applies learned outcomes to a fresh [result] for the same package.
     * Returns the result unchanged when nothing was learned for its
     * signature.
     */
    fun applyTo(result: AnalysisResult, entry: PackageMemoryEntry?): AnalysisResult {
        if (entry == null) return result
        val applied = entry.applied[result.methodSignature] ?: 0
        val skipped = entry.skipped[result.methodSignature] ?: 0
        if (applied == 0 && skipped == 0) return result

        val adj = adjustment(applied, skipped)
        val confidence = (result.confidence + adj).coerceIn(0, 99)
        val autoSelect = when {
            skipped > applied -> false
            applied > skipped -> result.autoSelect || (
                result.patchable && !result.risky && !result.serverEnforced &&
                    !result.thirdParty &&
                    result.type != AnalysisResult.Type.INSTALL_SOURCE &&
                    !(isBooleanReturnType(result.returnType) &&
                        ApkAnalyzer.isUiShowPredicateName(result.method))
                )
            else -> result.autoSelect
        }
        val sign = if (adj >= 0) "+" else "−"
        val learningLine =
            "package memory $sign${kotlin.math.abs(adj)} · applied ${applied}×, " +
                "skipped ${skipped}× for this package"
        val evidenceLine = if (applied > skipped) {
            "learned for this package: applied ${applied}× in earlier patches"
        } else {
            "learned for this package: skipped ${skipped}× in earlier patches"
        }
        return result.copy(
            confidence = confidence,
            autoSelect = autoSelect,
            learnedApplied = applied,
            learnedSkipped = skipped,
            evidence = result.evidence + evidenceLine,
            scoreBreakdown = result.scoreBreakdown + listOf(learningLine, "confidence = $confidence")
        )
    }

    private fun isBooleanReturnType(type: String): Boolean =
        type == "Z" || type == "Ljava/lang/Boolean;"
}
