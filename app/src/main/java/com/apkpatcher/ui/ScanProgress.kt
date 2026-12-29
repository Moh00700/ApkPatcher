package com.apkpatcher.ui

/**
 * Determinate scan progress: maps the analyzer's phase strings onto a
 * monotonic 0..1 fraction. The dex scan dominates runtime, so it owns
 * most of the range: indexing 0.04, code scan (per dex) 0.08–0.62,
 * call-graph trace 0.66, caller tracing (per dex) 0.66–0.86, scoring
 * 0.90, then the auxiliary passes (protection/assets/libraries/engine
 * and patch planning) fill the remainder. Unknown phases keep the
 * current value, and the result never moves backwards.
 */
object ScanProgressLogic {
    private val dexFractionRegex = Regex("""\(dex (\d+)/(\d+)\)""")

    fun forPhase(message: String, current: Float): Float {
        val lower = message.lowercase()
        val dex = dexFractionRegex.find(lower)
        val dexFraction = if (dex != null) {
            val done = dex.groupValues[1].toFloatOrNull() ?: 0f
            val total = dex.groupValues[2].toFloatOrNull() ?: 0f
            if (total > 0f) (done / total).coerceIn(0f, 1f) else 0f
        } else {
            null
        }
        val mapped = when {
            lower.contains("indexing classes") -> 0.04f
            lower.contains("scanning code") ->
                if (dexFraction != null) 0.08f + 0.54f * dexFraction else 0.08f
            lower.contains("tracing call graph") -> 0.66f
            lower.contains("tracing callers") ->
                if (dexFraction != null) 0.66f + 0.20f * dexFraction else 0.66f
            lower.contains("scoring") -> 0.90f
            lower.contains("checking protection") -> 0.93f
            lower.contains("scanning assets") -> 0.96f
            lower.contains("libraries") -> 0.98f
            lower.contains("engine files") -> 0.99f
            lower.contains("preparing patch previews") -> 0.995f
            else -> current
        }
        return maxOf(current, mapped).coerceIn(0f, 1f)
    }

    fun percent(progress: Float): Int =
        (progress.coerceIn(0f, 1f) * 100).toInt()
}
