package com.apkpatcher.ui

import com.apkpatcher.analyzer.AnalysisResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Pure-JVM tests for the patch-group toggle target and copy-command extraction. */
class SelectionLogicTest {

    private fun finding(
        name: String,
        risky: Boolean = false,
        autoSelect: Boolean = false,
        serverEnforced: Boolean = false,
        patchable: Boolean = false,
        type: AnalysisResult.Type = AnalysisResult.Type.FLAG_TOGGLE
    ): AnalysisResult =
        AnalysisResult(
            type = type,
            location = "Ltest/State;.$name()Z",
            method = name,
            confidence = 90,
            description = "test",
            patchHint = "test",
            methodSignature = "Ltest/State;->$name()Z",
            risky = risky,
            autoSelect = autoSelect,
            serverEnforced = serverEnforced,
            patchable = patchable
        )

    @Test
    fun extractBacktickCommandsPullsOnlyTheCodeSegments() {
        assertEquals(
            listOf("adb shell dumpsys package com.example"),
            extractBacktickCommands("Run `adb shell dumpsys package com.example` and check the output.")
        )
        assertEquals(
            listOf("first", "second --flag"),
            extractBacktickCommands("Run `first`, then `second --flag`, then stop.")
        )
        assertEquals(emptyList<String>(), extractBacktickCommands("No commands here."))
        assertEquals(emptyList<String>(), extractBacktickCommands("Run `` nothing."))
    }

    @Test
    fun mixedGroupTogglesOffWhenNonRiskyMembersAreAllOn() {
        val normal = finding("isPremium")
        val risky = finding("isSubscribed", risky = true)
        val group = listOf(normal, risky)

        // Risky member is off (the default), normal member is on: the group
        // must be able to toggle OFF. Previously counting the risky member
        // in "all on" made this permanently return "turn on".
        assertEquals(false, groupToggleTarget(group) { it == normal })
        // Normal member off -> turn on.
        assertEquals(true, groupToggleTarget(group) { false })
        // Everything on -> turn off.
        assertEquals(false, groupToggleTarget(group) { true })
    }

    @Test
    fun riskyOnlyGroupTogglesTheRiskyFindingsDirectly() {
        val risky = finding("isSubscribed", risky = true)
        assertEquals(true, groupToggleTarget(listOf(risky)) { false })
        assertEquals(false, groupToggleTarget(listOf(risky)) { true })
    }

    @Test
    fun emptyGroupToggleIsHarmlessOnTarget() {
        assertEquals(true, groupToggleTarget(emptyList()) { false })
    }

    @Test
    fun quickPatchPrefersRunnableSelectionIncludingExplicitRisky() {
        val normal = finding("isPremium", patchable = true)
        val risky = finding("isSubscribed", patchable = true, risky = true)
        val manual = finding("getDiscount")
        val chosen = quickPatchFindings(listOf(normal, risky, manual), profile = null) {
            it == normal || it == risky || it == manual
        }
        // Selection wins as-is; manual-only findings are never runnable.
        assertEquals(listOf(normal, risky), chosen)
    }

    @Test
    fun quickPatchFallsBackToRecommendedSkippingRiskyAndManual() {
        val normal = finding("isPremium", patchable = true)
        val risky = finding("isSubscribed", patchable = true, risky = true)
        val manual = finding("getDiscount")
        val chosen = quickPatchFindings(listOf(normal, risky, manual), profile = null) { false }
        assertEquals(listOf(normal), chosen)
        assertEquals(
            emptyList<AnalysisResult>(),
            quickPatchFindings(listOf(risky, manual), profile = null) { false }
        )
    }

    @Test
    fun recommendedGateRequiresAnalyzerAutoSelectAndCleanFlags() {
        assertTrue(isRecommendedGate(finding("isPremium", autoSelect = true)))
        // Collateral findings never carry the analyzer flag.
        assertFalse(isRecommendedGate(finding("getDiscount")))
        // Risky / server-enforced findings are never pre-checked, even if flagged.
        assertFalse(isRecommendedGate(finding("isSubscribed", risky = true, autoSelect = true)))
        assertFalse(
            isRecommendedGate(finding("isPremium", autoSelect = true, serverEnforced = true))
        )
        // Install-source findings stay governed by their own master switch.
        assertFalse(
            isRecommendedGate(
                finding(
                    "installer",
                    autoSelect = true,
                    type = AnalysisResult.Type.INSTALL_SOURCE
                )
            )
        )
    }
}
