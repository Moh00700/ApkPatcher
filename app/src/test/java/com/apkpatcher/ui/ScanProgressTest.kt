package com.apkpatcher.ui

import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.TamperRisk
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanProgressTest {

    @Test
    fun dexPhasesMapToFractionOfRange() {
        assertEquals(0.08f, ScanProgressLogic.forPhase("Scanning code…", 0f), 0.001f)
        assertEquals(
            0.35f,
            ScanProgressLogic.forPhase("Scanning code… (dex 1/2)", 0f),
            0.001f
        )
        assertEquals(
            0.62f,
            ScanProgressLogic.forPhase("Scanning code… (dex 2/2)", 0f),
            0.001f
        )
        assertEquals(
            0.76f,
            ScanProgressLogic.forPhase("Tracing callers… (dex 1/2)", 0f),
            0.001f
        )
    }

    @Test
    fun progressIsMonotonicAndClamped() {
        var progress = 0f
        for (phase in listOf(
            "Indexing classes…",
            "Scanning code… (dex 1/3)",
            "Tracing call graph…",
            "Scanning code… (dex 1/3)",
            "Scoring findings…",
            "Scanning assets…",
            "Preparing patch previews…"
        )) {
            val next = ScanProgressLogic.forPhase(phase, progress)
            assertTrue("$phase went backwards: $progress -> $next", next >= progress)
            progress = next
        }
        assertEquals(0.995f, progress, 0.001f)
        assertEquals(1f, ScanProgressLogic.forPhase("anything", 1.5f), 0.001f)
    }

    @Test
    fun unknownPhaseKeepsCurrent() {
        assertEquals(0.42f, ScanProgressLogic.forPhase("Mystery phase", 0.42f), 0.001f)
    }

    @Test
    fun riskSummaryCountsAndLevels() {
        val findings = listOf(
            finding(serverEnforced = true),
            finding(serverEnforced = true),
            finding(risky = true),
            finding(type = AnalysisResult.Type.TAMPER_CHECK),
            finding(thirdParty = true)
        )
        fun tamper(kind: TamperRisk.Kind) = TamperRisk(
            kind = kind,
            severity = TamperRisk.Severity.HIGH,
            title = "t",
            location = "loc",
            evidence = emptyList(),
            description = "d",
            recommendation = "r"
        )
        val tamper = listOf(
            tamper(TamperRisk.Kind.SIGNATURE_CHECK),
            tamper(TamperRisk.Kind.PLAY_INTEGRITY)
        )
        val summary = riskSummary(findings, tamper)
        assertEquals(2, summary.signatureChecks)
        assertEquals(1, summary.integrityChecks)
        assertEquals(2, summary.serverEnforced)
        assertEquals(1, summary.riskyGetters)
        assertEquals(1, summary.manualOnlySdk)
        assertEquals(RiskLevel.HIGH, summary.level)
        assertEquals(7, summary.total)
    }

    @Test
    fun riskSummaryCleanScanIsLow() {
        val summary = riskSummary(listOf(finding()), emptyList())
        assertEquals(0, summary.total)
        assertEquals(RiskLevel.LOW, summary.level)
    }

    @Test
    fun batteryPolicyTiers() {
        assertEquals(
            ParticleBatteryPolicy.FULL,
            particleBatteryPolicy(BatterySnapshot(80, false, false), batteryAware = true)
        )
        assertEquals(
            ParticleBatteryPolicy.FULL,
            particleBatteryPolicy(BatterySnapshot(5, true, false), batteryAware = true)
        )
        assertFalsePolicy(
            particleBatteryPolicy(BatterySnapshot(90, false, true), batteryAware = true)
        )
        assertEquals(
            0.15f,
            particleBatteryPolicy(BatterySnapshot(10, false, false), true).densityScale,
            0.001f
        )
        assertEquals(
            0.4f,
            particleBatteryPolicy(BatterySnapshot(20, false, false), true).densityScale,
            0.001f
        )
        assertEquals(
            0.7f,
            particleBatteryPolicy(BatterySnapshot(35, false, false), true).densityScale,
            0.001f
        )
        // Opt-out always full, even in power save.
        assertEquals(
            ParticleBatteryPolicy.FULL,
            particleBatteryPolicy(BatterySnapshot(5, false, true), batteryAware = false)
        )
    }

    private fun assertFalsePolicy(policy: ParticleBatteryPolicy) {
        assertTrue(!policy.enabled && policy.densityScale == 0f)
    }

    private fun finding(
        type: AnalysisResult.Type = AnalysisResult.Type.PREMIUM_CHECK,
        serverEnforced: Boolean = false,
        risky: Boolean = false,
        thirdParty: Boolean = false
    ) = AnalysisResult(
        type = type,
        location = "com.example.X.m()",
        method = "m",
        confidence = 50,
        description = "test",
        patchHint = "test",
        serverEnforced = serverEnforced,
        risky = risky,
        thirdParty = thirdParty
    )
}
