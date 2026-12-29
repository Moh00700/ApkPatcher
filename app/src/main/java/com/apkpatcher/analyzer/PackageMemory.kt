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
/**
 * A patch recipe: the outcome history of one class+method (ignoring
 * parameter/return changes between app versions). Exact findings
 * match by signature first; recipes are the cross-version fallback
 * when R8 renamed parameters or the signature otherwise drifted.
 */
@kotlinx.serialization.Serializable
data class PatchRecipe(
    val appliedCount: Int = 0,
    val skippedCount: Int = 0,
    val lastAppVersion: String? = null,
    val strategies: List<String> = emptyList()
)

@kotlinx.serialization.Serializable
data class PackageMemoryEntry(
    val applied: MutableMap<String, Int> = mutableMapOf(),
    val skipped: MutableMap<String, Int> = mutableMapOf(),
    /** Cross-version recipes keyed by "classType->methodName". */
    val recipes: MutableMap<String, PatchRecipe> = mutableMapOf()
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

    fun recipeKey(classType: String, methodName: String): String =
        "$classType->$methodName"

    /** Records one applied/skipped outcome into the cross-version recipe. */
    fun recordRecipe(
        entry: PackageMemoryEntry,
        classType: String,
        methodName: String,
        applied: Boolean,
        appVersion: String?,
        strategy: String?
    ) {
        val key = recipeKey(classType, methodName)
        val current = entry.recipes[key] ?: PatchRecipe()
        val strategies = if (applied && !strategy.isNullOrBlank() &&
            strategy !in current.strategies
        ) {
            (current.strategies + strategy).take(3)
        } else {
            current.strategies
        }
        entry.recipes[key] = current.copy(
            appliedCount = if (applied) {
                (current.appliedCount + 1).coerceAtMost(MAX_COUNT)
            } else {
                current.appliedCount
            },
            skippedCount = if (!applied) {
                (current.skippedCount + 1).coerceAtMost(MAX_COUNT)
            } else {
                current.skippedCount
            },
            lastAppVersion = appVersion ?: current.lastAppVersion,
            strategies = strategies
        )
    }

    private data class Applicable(
        val applied: Int,
        val skipped: Int,
        val recipeAdj: Double,
        val recipeLine: PatchRecipe?
    )

    /**
     * Applies learned outcomes to a fresh [result] for the same package.
     * Exact signature memory wins; otherwise a cross-version recipe for
     * the same class+method applies at half strength. Returns the
     * result unchanged when nothing was learned.
     */
    fun applyTo(result: AnalysisResult, entry: PackageMemoryEntry?): AnalysisResult {
        if (entry == null) return result
        val exactApplied = entry.applied[result.methodSignature] ?: 0
        val exactSkipped = entry.skipped[result.methodSignature] ?: 0
        val recipe = entry.recipes[recipeKey(result.classType, result.method)]
        val (applied, skipped, recipeAdj, recipeLine) = when {
            exactApplied > 0 || exactSkipped > 0 ->
                Applicable(exactApplied, exactSkipped, 1.0, null)
            recipe != null && (recipe.appliedCount > 0 || recipe.skippedCount > 0) ->
                Applicable(
                    recipe.appliedCount,
                    recipe.skippedCount,
                    0.5,
                    recipe
                )
            else -> return result
        }

        val adj = (adjustment(applied, skipped) * recipeAdj).toInt()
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
        val learningLine = if (recipeLine != null) {
            "patch recipe $sign${kotlin.math.abs(adj)} · applied ${applied}×, " +
                "skipped ${skipped}× across versions (last in v${recipeLine.lastAppVersion ?: "?"})"
        } else {
            "package memory $sign${kotlin.math.abs(adj)} · applied ${applied}×, " +
                "skipped ${skipped}× for this package"
        }
        val evidenceLine = when {
            recipeLine != null && applied > skipped ->
                "patch recipe: applied ${applied}× in earlier versions " +
                    "(same class+method${recipeLine.strategies.firstOrNull()?.let { ", via $it" } ?: ""})"
            recipeLine != null ->
                "patch recipe: skipped ${skipped}× in earlier versions (same class+method)"
            applied > skipped ->
                "learned for this package: applied ${applied}× in earlier patches"
            else ->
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
