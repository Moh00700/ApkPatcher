package com.apkpatcher.ui

import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.data.local.ScanRecord
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HistoryLogicTest {

    private fun finding(
        method: String,
        confidence: Int = 90,
        type: AnalysisResult.Type = AnalysisResult.Type.FLAG_TOGGLE,
        patchable: Boolean = true
    ): AnalysisResult =
        AnalysisResult(
            type = type,
            location = "Ltest/State;.$method()",
            method = method,
            confidence = confidence,
            description = "test",
            patchHint = "test",
            methodSignature = "Ltest/State;->$method()Z",
            patchable = patchable
        )

    private fun record(
        fileName: String,
        appLabel: String? = null,
        packageName: String? = null,
        patchableCount: Int = 0,
        rootCount: Int = 0
    ): ScanRecord =
        ScanRecord(
            fileName = fileName,
            appLabel = appLabel,
            packageName = packageName,
            patchableCount = patchableCount,
            rootCount = rootCount,
            appInfoJson = "{}",
            findingsJson = "[]"
        )

    @Test
    fun searchMatchesLabelPackageFileAndVersionCaseInsensitively() {
        val rec = record("my-app.apk", appLabel = "My App", packageName = "com.example.myapp")
        assertTrue(historyRecordMatches(rec, ""))
        assertTrue(historyRecordMatches(rec, "  "))
        assertTrue(historyRecordMatches(rec, "my app"))
        assertTrue(historyRecordMatches(rec, "EXAMPLE.MY"))
        assertTrue(historyRecordMatches(rec, "my-app.apk"))
        assertFalse(historyRecordMatches(rec, "other"))
    }

    @Test
    fun diffReportsAddedRemovedAndChangedFindings() {
        val before = listOf(
            finding("isPremium", confidence = 80),
            finding("isVip"),
            finding("isAdsEnabled", type = AnalysisResult.Type.FLAG_TOGGLE)
        )
        val after = listOf(
            finding("isPremium", confidence = 95),
            finding("isSubscribed"),
            finding("isAdsEnabled", type = AnalysisResult.Type.FLAG_TOGGLE)
        )

        val diff = diffFindings(before, after)
        assertEquals(listOf("isSubscribed"), diff.added.map { it.method })
        assertEquals(listOf("isVip"), diff.removed.map { it.method })
        assertEquals(1, diff.changed.size)
        assertEquals("isPremium", diff.changed[0].first.method)
        assertEquals(80, diff.changed[0].first.confidence)
        assertEquals(95, diff.changed[0].second.confidence)
    }

    @Test
    fun outcomeFilterMatchesPatchableAndRootCounts() {
        val plain = record("plain.apk")
        val patchable = record("patchable.apk", patchableCount = 3)
        val rooted = record("rooted.apk", patchableCount = 1, rootCount = 2)
        assertTrue(historyRecordMatchesOutcome(plain, HistoryOutcomeFilter.ALL))
        assertTrue(historyRecordMatchesOutcome(patchable, HistoryOutcomeFilter.ALL))
        assertFalse(historyRecordMatchesOutcome(plain, HistoryOutcomeFilter.PATCHABLE))
        assertTrue(historyRecordMatchesOutcome(patchable, HistoryOutcomeFilter.PATCHABLE))
        assertFalse(historyRecordMatchesOutcome(patchable, HistoryOutcomeFilter.ROOT_GATES))
        assertTrue(historyRecordMatchesOutcome(rooted, HistoryOutcomeFilter.ROOT_GATES))
    }

    @Test
    fun diffOfIdenticalScansIsEmpty() {
        val findings = listOf(finding("isPremium"), finding("isVip"))
        val diff = diffFindings(findings, findings)
        assertTrue(diff.added.isEmpty())
        assertTrue(diff.removed.isEmpty())
        assertTrue(diff.changed.isEmpty())
    }
}
