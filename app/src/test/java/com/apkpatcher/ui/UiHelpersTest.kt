package com.apkpatcher.ui

import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.analyzer.EngineWorkflow
import com.apkpatcher.analyzer.LuaGatePatcher
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UiHelpersTest {

    private fun finding(
        patchable: Boolean = true,
        thirdParty: Boolean = false,
        serverEnforced: Boolean = false,
        risky: Boolean = false,
        callerPatchable: Boolean = false,
        type: AnalysisResult.Type = AnalysisResult.Type.PREMIUM_CHECK
    ): AnalysisResult = AnalysisResult(
        type = type,
        location = "com.example.Gate.isPremium",
        method = "isPremium",
        confidence = 85,
        description = "test",
        patchHint = "test",
        patchable = patchable,
        thirdParty = thirdParty,
        serverEnforced = serverEnforced,
        risky = risky,
        callerPatchable = callerPatchable
    )

    @Test
    fun confidenceLabelTiers() {
        assertEquals("HIGH", confidenceLabel(80))
        assertEquals("HIGH", confidenceLabel(95))
        assertEquals("MEDIUM", confidenceLabel(79))
        assertEquals("MEDIUM", confidenceLabel(60))
        assertEquals("LOW", confidenceLabel(59))
        assertEquals("LOW", confidenceLabel(45))
    }

    @Test
    fun quickFilterHighMatchesEightyAndAbove() {
        assertEquals("HIGH 80%+", QuickFilter.HIGH.label())
        assertEquals(80, HIGH_CONFIDENCE)
        assertTrue(QuickFilter.entries.any { it == QuickFilter.HIGH })
    }

    @Test
    fun findingWhyOrder() {
        assertTrue(findingWhy(finding(thirdParty = true)).contains("Third-party"))
        assertTrue(findingWhy(finding(serverEnforced = true)).contains("server"))
        assertTrue(findingWhy(finding(risky = true)).contains("Model getter"))
        assertTrue(findingWhy(finding(callerPatchable = true)).contains("callers"))
        assertTrue(findingWhy(finding()).contains("Auto-patch"))
        assertTrue(
            findingWhy(finding(patchable = false, type = AnalysisResult.Type.TAMPER_CHECK))
                .contains("Tamper check")
        )
    }

    @Test
    fun luaAssetFindingIsAutoPatchableEvenWhenDexPatchingIsOff() {
        val luaProfile = AppProfile(
            engine = AppProfile.Engine.LUA,
            label = "Lua",
            summary = "",
            notes = emptyList(),
            dexPatchable = false
        )
        val lua = AnalysisResult(
            type = AnalysisResult.Type.LUA_GATE,
            location = "assets/game.lua:1",
            method = "isPremium",
            confidence = 70,
            description = "test",
            patchHint = "test",
            patchable = true,
            assetPath = "assets/game.lua",
            assetToken = "isPremium",
            patchEngine = LuaGatePatcher.PATCH_ENGINE
        )
        assertTrue(isAutoPatchable(lua, luaProfile))
        assertTrue(isAutoPatchable(lua, null))
    }

    @Test
    fun workflowCopyTextIncludesCommandsAndNumberedSteps() {
        val workflow = EngineWorkflow(
            commands = listOf("unzip app.apk"),
            steps = listOf("First step", "Second step")
        )
        assertEquals(
            "$ unzip app.apk\n\n1. First step\n2. Second step\n",
            workflowCopyText(workflow)
        )
    }
}
