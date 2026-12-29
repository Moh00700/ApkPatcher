package com.apkpatcher.ui

import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.TamperRisk

/** Overall patch-risk level derived from a scan's risk signals. */
enum class RiskLevel { LOW, MEDIUM, HIGH }

/**
 * Aggregated risk signals for one scan, for the risk summary visual:
 * counts per category plus an overall [level]. Pure logic over the
 * findings and tamper risks already collected by the scan.
 */
data class RiskSummary(
    val signatureChecks: Int,
    val integrityChecks: Int,
    val serverEnforced: Int,
    val riskyGetters: Int,
    val manualOnlySdk: Int,
    val pairIpGuards: Int,
    val level: RiskLevel
) {
    /** Sum of all segment counts (the segmented-bar denominator). */
    val total: Int
        get() = signatureChecks + integrityChecks + serverEnforced +
            riskyGetters + manualOnlySdk + pairIpGuards

    companion object {
        val EMPTY = RiskSummary(0, 0, 0, 0, 0, 0, RiskLevel.LOW)
    }
}

fun riskSummary(findings: List<AnalysisResult>, tamperRisks: List<TamperRisk>): RiskSummary {
    val signatureChecks = tamperRisks.count { it.kind == TamperRisk.Kind.SIGNATURE_CHECK } +
        findings.count { it.type == AnalysisResult.Type.TAMPER_CHECK }
    val integrityChecks = tamperRisks.count { it.kind != TamperRisk.Kind.SIGNATURE_CHECK }
    val serverEnforced = findings.count { it.serverEnforced }
    val riskyGetters = findings.count { it.risky }
    val manualOnlySdk = findings.count { it.thirdParty && !it.callerPatchable }
    val pairIpGuards = findings.count {
        it.type == AnalysisResult.Type.PAIRIP_GUARD ||
            it.type == AnalysisResult.Type.PAIRIP_NATIVE
    }
    // Weighted score: signature checks break re-signed installs outright,
    // integrity checks may re-lock at runtime, risky getters can crash,
    // server-enforced values can simply be re-checked.
    val score = signatureChecks * 3 + integrityChecks * 2 + riskyGetters * 2 + serverEnforced
    val level = when {
        signatureChecks > 0 || score >= 6 -> RiskLevel.HIGH
        score >= 2 -> RiskLevel.MEDIUM
        else -> RiskLevel.LOW
    }
    return RiskSummary(
        signatureChecks = signatureChecks,
        integrityChecks = integrityChecks,
        serverEnforced = serverEnforced,
        riskyGetters = riskyGetters,
        manualOnlySdk = manualOnlySdk,
        pairIpGuards = pairIpGuards,
        level = level
    )
}
