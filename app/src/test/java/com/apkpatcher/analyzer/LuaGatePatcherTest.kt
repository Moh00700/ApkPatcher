package com.apkpatcher.analyzer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LuaGatePatcherTest {

    @Test
    fun rewritesGuardsAssignmentsComparisonsAndFunctions() {
        val input = """
            local isPremium = false
            if isPremium then showPremium() end
            if not isPremium then showPaywall() end
            if isPremium == false then lock() end
            function Player:isPremium() return false end
        """.trimIndent()

        val result = LuaGatePatcher.rewrite(input, listOf("isPremium"))
        assertEquals(
            """
            local isPremium = true
            if isPremium then showPremium() end
            if false then showPaywall() end
            if false then lock() end
            function Player:isPremium() return true end
            """.trimIndent(),
            result.text
        )
        assertEquals(4, result.edits)
        assertTrue(result.applied["ispremium"].orEmpty().isNotEmpty())
    }

    @Test
    fun rewritesPrefixedFieldsSnakeCaseAndNegatedComparisons() {
        val input = """
            if self.has_pro == false then paywall() end
            if has_pro ~= true then paywall2() end
            if true ~= has_pro then paywall3() end
            if false == has_pro then paywall4() end
            if not self.has_pro then paywall5() end
            self.has_pro = false
            local flags = { has_pro = false }
        """.trimIndent()

        val result = LuaGatePatcher.rewrite(input, listOf("has_pro"))
        assertEquals(
            """
            if false then paywall() end
            if false then paywall2() end
            if false then paywall3() end
            if false then paywall4() end
            if false then paywall5() end
            self.has_pro = true
            local flags = { has_pro = true }
            """.trimIndent(),
            result.text
        )
        assertEquals(7, result.edits)
    }

    @Test
    fun rewritesTrueComparisonsToTrue() {
        val input = """
            if isVip == true then vip() end
            if isVip ~= false then vip2() end
            if true == isVip then vip3() end
            if false ~= isVip then vip4() end
        """.trimIndent()

        val result = LuaGatePatcher.rewrite(input, listOf("isVip"))
        assertEquals(
            """
            if true then vip() end
            if true then vip2() end
            if true then vip3() end
            if true then vip4() end
            """.trimIndent(),
            result.text
        )
        assertEquals(4, result.edits)
    }

    @Test
    fun leavesCommentsStringsLongStringsAndOtherIdentifiersAlone() {
        val input = """
            -- isPremium = false
            --[[ if not isPremium then ]]
            local s = "isPremium = false"
            local t = 'if isPremium == false then'
            local u = [[
            if not isPremium then
            ]]
            local v = [=[ isPremium = false ]=]
            local isPremiumPlus = false
            isPremiumPlus = false
        """.trimIndent()

        val result = LuaGatePatcher.rewrite(input, listOf("isPremium"))
        assertEquals(input, result.text)
        assertEquals(0, result.edits)
        assertTrue(result.applied.isEmpty())
    }

    @Test
    fun ignoresNonIdentifierTokens() {
        val result = LuaGatePatcher.rewrite("local isPremium = false", listOf("isPremium =", "", " "))
        assertEquals("local isPremium = false", result.text)
        assertEquals(0, result.edits)
    }
}
