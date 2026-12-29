package com.apkpatcher.analyzer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PackageMemoryTest {

    private fun result(
        confidence: Int = 50,
        autoSelect: Boolean = false,
        risky: Boolean = false,
        serverEnforced: Boolean = false,
        showPredicate: Boolean = false
    ) = AnalysisResult(
        type = AnalysisResult.Type.PREMIUM_CHECK,
        location = "com.example.Billing.isPremium()",
        method = if (showPredicate) "showLock" else "isPremium",
        confidence = confidence,
        description = "test",
        patchHint = "test",
        methodSignature = "Lcom/example/Billing;->isPremium()Z",
        returnType = "Z",
        patchable = true,
        autoSelect = autoSelect,
        risky = risky,
        serverEnforced = serverEnforced
    )

    @Test
    fun adjustmentIsCappedBothWays() {
        assertEquals(0, PackageMemoryLogic.adjustment(0, 0))
        assertEquals(12, PackageMemoryLogic.adjustment(2, 0))
        assertEquals(-12, PackageMemoryLogic.adjustment(0, 2))
        assertEquals(18, PackageMemoryLogic.adjustment(9, 0))
        assertEquals(-18, PackageMemoryLogic.adjustment(0, 9))
        assertEquals(0, PackageMemoryLogic.adjustment(2, 2))
    }

    @Test
    fun appliedOutcomesPreCheckAndBoost() {
        val entry = PackageMemoryEntry(applied = mutableMapOf("Lcom/example/Billing;->isPremium()Z" to 2))
        val learned = PackageMemoryLogic.applyTo(result(confidence = 50), entry)
        assertEquals(62, learned.confidence)
        assertTrue(learned.autoSelect)
        assertEquals(2, learned.learnedApplied)
        assertTrue(learned.scoreBreakdown.any { it.contains("package memory +12") })
        assertTrue(learned.evidence.any { it.contains("applied 2×") })
    }

    @Test
    fun skippedOutcomesUncheckAndDrop() {
        val entry = PackageMemoryEntry(skipped = mutableMapOf("Lcom/example/Billing;->isPremium()Z" to 3))
        val learned = PackageMemoryLogic.applyTo(result(confidence = 80, autoSelect = true), entry)
        assertEquals(62, learned.confidence)
        assertFalse(learned.autoSelect)
        assertEquals(3, learned.learnedSkipped)
    }

    @Test
    fun learningNeverOverridesSafetyGates() {
        val entry = PackageMemoryEntry(applied = mutableMapOf("Lcom/example/Billing;->isPremium()Z" to 5))
        assertFalse(PackageMemoryLogic.applyTo(result(risky = true), entry).autoSelect)
        assertFalse(PackageMemoryLogic.applyTo(result(serverEnforced = true), entry).autoSelect)
        assertFalse(
            PackageMemoryLogic.applyTo(result(showPredicate = true), entry).autoSelect
        )
    }

    @Test
    fun noMemoryLeavesResultUntouched() {
        val r = result()
        assertEquals(r, PackageMemoryLogic.applyTo(r, null))
        assertEquals(r, PackageMemoryLogic.applyTo(r, PackageMemoryEntry()))
    }

    @Test
    fun recordCapsCounts() {
        val entry = PackageMemoryEntry()
        repeat(9) {
            PackageMemoryLogic.record(entry, listOf("sig"), listOf("other"))
        }
        assertEquals(5, entry.applied["sig"])
        assertEquals(5, entry.skipped["other"])
    }

    @Test
    fun recipeAppliesAcrossVersionsAtHalfStrength() {
        // Same class+method, different params (signature drifted between
        // app versions): the recipe still applies, at half adjustment.
        val entry = PackageMemoryEntry()
        PackageMemoryLogic.recordRecipe(
            entry, "Lcom/example/Billing;", "isPremium",
            applied = true, appVersion = "1.0", strategy = "RETURN_OVERRIDE"
        )
        PackageMemoryLogic.recordRecipe(
            entry, "Lcom/example/Billing;", "isPremium",
            applied = true, appVersion = "1.1", strategy = "RETURN_OVERRIDE"
        )
        val drifted = result().copy(
            classType = "Lcom/example/Billing;",
            methodSignature = "Lcom/example/Billing;->isPremium(I)Z",
            returnType = "Z"
        )
        val learned = PackageMemoryLogic.applyTo(drifted, entry)
        // adjustment(2,0)=12, recipe scale 0.5 -> +6
        assertEquals(56, learned.confidence)
        assertTrue(learned.autoSelect)
        assertTrue(learned.evidence.any { it.contains("patch recipe") })
        assertTrue(learned.scoreBreakdown.any { it.contains("patch recipe +6") })
        assertEquals("1.1", entry.recipes.values.single().lastAppVersion)
        assertEquals(listOf("RETURN_OVERRIDE"), entry.recipes.values.single().strategies)
    }

    @Test
    fun exactSignatureWinsOverRecipe() {
        val entry = PackageMemoryEntry(
            applied = mutableMapOf("Lcom/example/Billing;->isPremium()Z" to 1)
        )
        PackageMemoryLogic.recordRecipe(
            entry, "Lcom/example/Billing;", "isPremium",
            applied = true, appVersion = "9.9", strategy = null
        )
        val learned = PackageMemoryLogic.applyTo(
            result().copy(classType = "Lcom/example/Billing;"), entry
        )
        // Exact path: +6 (not recipe halving of a different count)
        assertEquals(56, learned.confidence)
        assertTrue(learned.scoreBreakdown.any { it.contains("package memory +6") })
    }

    @Test
    fun base64PremiumStringDecodes() {
        assertEquals("is_premium", ApkAnalyzer.decodeBase64TextOrNull("aXNfcHJlbWl1bQ=="))
        assertEquals("has_subscribe", ApkAnalyzer.decodeBase64TextOrNull("aGFzX3N1YnNjcmliZQ=="))
        assertEquals(null, ApkAnalyzer.decodeBase64TextOrNull("not base64 at all!!!"))
        assertEquals(null, ApkAnalyzer.decodeBase64TextOrNull("short"))
    }
}
