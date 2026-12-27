package com.apkpatcher.ui

import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.data.local.ScanRecord

/** Result of comparing two saved scans finding-by-finding. */
internal data class HistoryDiff(
    val added: List<AnalysisResult>,
    val removed: List<AnalysisResult>,
    /** (before, after) pairs present in both scans but with a changed type/confidence/patchable flag. */
    val changed: List<Pair<AnalysisResult, AnalysisResult>>
)

/** True when [record] matches the history search [query] (blank query matches everything). */
internal fun historyRecordMatches(record: ScanRecord, query: String): Boolean {
    val q = query.trim().lowercase()
    if (q.isEmpty()) return true
    return listOfNotNull(record.appLabel, record.packageName, record.fileName, record.versionName)
        .any { it.lowercase().contains(q) }
}

/** Outcome filters for the history list. */
internal enum class HistoryOutcomeFilter { ALL, PATCHABLE, ROOT_GATES }

/** True when [record]'s scan outcome matches [filter]. */
internal fun historyRecordMatchesOutcome(
    record: ScanRecord,
    filter: HistoryOutcomeFilter
): Boolean = when (filter) {
    HistoryOutcomeFilter.ALL -> true
    HistoryOutcomeFilter.PATCHABLE -> record.patchableCount > 0
    HistoryOutcomeFilter.ROOT_GATES -> record.rootCount > 0
}

private fun diffKey(r: AnalysisResult): String =
    r.methodSignature.ifBlank { r.location }

/**
 * Diffs two scans' findings by method signature: findings only in [after] are
 * added, only in [before] are removed, and findings present in both whose
 * type, confidence or patchability changed are reported as changed pairs.
 */
internal fun diffFindings(
    before: List<AnalysisResult>,
    after: List<AnalysisResult>
): HistoryDiff {
    val beforeByKey = before.associateBy { diffKey(it) }
    val afterByKey = after.associateBy { diffKey(it) }
    val added = afterByKey.filterKeys { it !in beforeByKey }.values.toList()
    val removed = beforeByKey.filterKeys { it !in afterByKey }.values.toList()
    val changed = beforeByKey.entries.mapNotNull { (key, old) ->
        val new = afterByKey[key] ?: return@mapNotNull null
        if (old.type == new.type && old.confidence == new.confidence && old.patchable == new.patchable) {
            null
        } else {
            old to new
        }
    }
    return HistoryDiff(added, removed, changed)
}
