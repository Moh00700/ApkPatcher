package com.apkpatcher.ui

import com.apkpatcher.analyzer.AnalysisResult
import org.junit.Assert.assertEquals
import org.junit.Test

class PresetLogicTest {

    private fun finding(
        type: AnalysisResult.Type,
        sig: String,
        risky: Boolean = false,
        patchable: Boolean = true
    ) = AnalysisResult(
        type = type,
        location = "Ltest/X;->$sig",
        method = sig,
        confidence = 90,
        description = "test",
        patchHint = "",
        methodSignature = sig,
        patchable = patchable,
        risky = risky
    )

    private val allPatchable: (AnalysisResult) -> Boolean = { it.patchable }

    private val mixed = listOf(
        finding(AnalysisResult.Type.PREMIUM_CHECK, "premium"),
        finding(AnalysisResult.Type.BILLING_GATE, "billing"),
        finding(AnalysisResult.Type.TRACKER_CALL, "tracker"),
        finding(AnalysisResult.Type.PROMOTED_CONTENT, "promo"),
        finding(AnalysisResult.Type.TAMPER_CHECK, "tamper"),
        finding(AnalysisResult.Type.ROOT_GATE, "root"),
        finding(AnalysisResult.Type.INSTALL_SOURCE, "installer"),
        finding(AnalysisResult.Type.OBSCURED_LOGIC, "obscured"),
        finding(AnalysisResult.Type.PREMIUM_CHECK, "riskyPremium", risky = true),
        finding(AnalysisResult.Type.PREMIUM_CHECK, "manual", patchable = false)
    )

    @Test
    fun unlockPremiumSelectsPremiumLayerOnly() {
        assertEquals(
            setOf("premium", "billing", "root"),
            presetSelection(PatchPreset.UNLOCK_PREMIUM, mixed, allPatchable)
        )
    }

    @Test
    fun removeAdsSelectsTrackersOnly() {
        assertEquals(
            setOf("tracker", "promo"),
            presetSelection(PatchPreset.REMOVE_ADS, mixed, allPatchable)
        )
    }

    @Test
    fun bypassProtectionsSelectsTamperRootLicense() {
        assertEquals(
            setOf("tamper", "root"),
            presetSelection(PatchPreset.BYPASS_PROTECTIONS, mixed, allPatchable)
        )
    }

    @Test
    fun everythingSelectsAllPatchableExceptRiskyAndInstaller() {
        assertEquals(
            setOf("premium", "billing", "tracker", "promo", "tamper", "root", "obscured"),
            presetSelection(PatchPreset.EVERYTHING, mixed, allPatchable)
        )
    }

    @Test
    fun patchablePredicateIsRespected() {
        // Caller-patchable SDK findings arrive with patchable=true from the
        // analyzer + a caller-aware predicate from the UI; simulate by
        // excluding billing here.
        val selection = presetSelection(PatchPreset.UNLOCK_PREMIUM, mixed) {
            it.patchable && it.type != AnalysisResult.Type.BILLING_GATE
        }
        assertEquals(setOf("premium", "root"), selection)
    }
}
