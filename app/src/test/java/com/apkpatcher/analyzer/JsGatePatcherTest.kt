package com.apkpatcher.analyzer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class JsGatePatcherTest {

    @Test
    fun rewritesGuardsAssignmentsAndObjectLiterals() {
        val input = """
            const state = { isPremium: false, isVip: false };
            function gate() {
              if (!isPremium) { return "locked"; }
              if (isVip) { showVip(); }
              if (isPremium === false) { nope(); }
              if (isPremium === true) { yes(); }
              if (isVip == true) { yesVip(); }
              isPremium = false;
              return "ok";
            }
        """.trimIndent()

        val result = JsGatePatcher.rewrite(input, listOf("isPremium", "isVip"))
        assertEquals(
            """
            const state = { isPremium: true, isVip: true };
            function gate() {
              if (false) { return "locked"; }
              if (true) { showVip(); }
              if (false) { nope(); }
              if (true) { yes(); }
              if (true) { yesVip(); }
              isPremium = true;
              return "ok";
            }
            """.trimIndent(),
            result.text
        )
        assertEquals(8, result.edits)
        assertTrue(result.applied["ispremium"].orEmpty().isNotEmpty())
        assertTrue(result.applied["isvip"].orEmpty().isNotEmpty())
    }

    @Test
    fun rewritesThisAndMethodCallForms() {
        val input = """
            if (!this.isPremium()) { lock(); }
            if (this.isVip) { vip(); }
            this.isPremium = false;
            obj.isPremium = false;
        """.trimIndent()

        val result = JsGatePatcher.rewrite(input, listOf("isPremium", "isVip"))
        assertEquals(
            """
            if (false) { lock(); }
            if (true) { vip(); }
            this.isPremium = true;
            obj.isPremium = true;
            """.trimIndent(),
            result.text
        )
        assertEquals(4, result.edits)
    }

    @Test
    fun leavesCommentsStringsTemplatesRegexesAndOtherIdentifiersAlone() {
        val input = """
            // if (!isPremium) isPremium = false; { isPremium: false }
            /* isPremium = false; if (isPremium) {} */
            const note = "if (!isPremium) isPremium = false; { isPremium: false }";
            const single = 'isPremium = false';
            const tpl = `if (!isPremium) ${'$'}{isPremium = false} isPremium = false`;
            const re = /if \(!isPremium\)|isPremium = false/gi;
            const reClass = /[a-z\/]+isPremium = false/i;
            const myisPremium = false;
            if (!myisPremium) { keep(); }
            const flag = cond ? "isPremium" : false;
        """.trimIndent()

        val result = JsGatePatcher.rewrite(input, listOf("isPremium"))
        assertEquals(0, result.edits)
        assertEquals(input, result.text)
        assertTrue(result.applied.isEmpty())
    }

    @Test
    fun rewritesQuotedObjectLiteralKeysOnlyInPropertyPosition() {
        val input = """
            const cfg = { "isPremium": false, 'isVip' : false, nested: { "isPremium"  :  false } };
            const ternary = cond ? "isPremium" : false;
            const value = "isPremium" === false;
        """.trimIndent()

        val result = JsGatePatcher.rewrite(input, listOf("isPremium", "isVip"))
        assertEquals(
            """
            const cfg = { "isPremium": true, 'isVip' : true, nested: { "isPremium"  :  true } };
            const ternary = cond ? "isPremium" : false;
            const value = "isPremium" === false;
            """.trimIndent(),
            result.text
        )
        assertEquals(3, result.edits)
    }

    @Test
    fun doesNotBridgeAcrossCommentsOrStrings() {
        val input = """
            if (!isPremium /* why */) { keep(); }
            isPremium /* why */ = false;
            isPremium = "false";
            isPremium == false;
        """.trimIndent()

        val result = JsGatePatcher.rewrite(input, listOf("isPremium"))
        assertEquals(0, result.edits)
        assertEquals(input, result.text)
    }

    @Test
    fun escapedTokenWithDollarIsRewrittenAndNotConfusedWithPlainToken() {
        val input = """
            const ${'$'}gate = false;
            if (!${'$'}gate) { locked(); }
            const isGate = false;
        """.trimIndent()

        val result = JsGatePatcher.rewrite(input, listOf("\$gate"))
        assertEquals(
            """
            const ${'$'}gate = true;
            if (false) { locked(); }
            const isGate = false;
            """.trimIndent(),
            result.text
        )
        assertEquals(2, result.edits)
    }

    @Test
    fun rewritesMinifiedBangLiteralsLikeFalseAndTrue() {
        val input = """
            const s={isPremium:!1,"isVip":!1};
            let x=!1;
            isPremium=!1;
            if(isPremium===!1){a();}
            if(isVip==!0){b();}
            if(isPremium!==!1){keep();}
            isPremium!=!1;
            isPremium=!10;
        """.trimIndent()

        val result = JsGatePatcher.rewrite(input, listOf("isPremium", "isVip"))
        assertEquals(
            """
            const s={isPremium:true,"isVip":true};
            let x=!1;
            isPremium=true;
            if (false){a();}
            if (true){b();}
            if (true){keep();}
            isPremium!=!1;
            isPremium=!10;
            """.trimIndent(),
            result.text
        )
        assertEquals(6, result.edits)
    }

    @Test
    fun rewritesReversedAndNegatedComparisons() {
        val input = """
            if (!1 === isPremium) { a(); }
            if (!0 == isVip) { b(); }
            if (isPremium !== !1) { c(); }
            if (isVip != true) { d(); }
            if (isPremium !== !1 && ok) { keep(); }
            if (!10 === isPremium) { keep2(); }
        """.trimIndent()

        val result = JsGatePatcher.rewrite(input, listOf("isPremium", "isVip"))
        assertEquals(
            """
            if (false) { a(); }
            if (true) { b(); }
            if (true) { c(); }
            if (false) { d(); }
            if (isPremium !== !1 && ok) { keep(); }
            if (!10 === isPremium) { keep2(); }
            """.trimIndent(),
            result.text
        )
        assertEquals(4, result.edits)
    }

    @Test
    fun rewritesTernaryAssignmentsToAlwaysTrue() {
        val input = """
            isPremium = cond ? !0 : !1;
            isVip = other ? false : true;
            this.isPremium = x > 1 ? true : false;
            isPremium = cond ? !0 : isVip;
        """.trimIndent()

        val result = JsGatePatcher.rewrite(input, listOf("isPremium", "isVip"))
        assertEquals(
            """
            isPremium = cond ? !0 : true;
            isVip = other ? true : true;
            this.isPremium = x > 1 ? true : true;
            isPremium = cond ? !0 : isVip;
            """.trimIndent(),
            result.text
        )
        assertEquals(3, result.edits)
    }

    @Test
    fun isIdempotentAndPreservesNonTargets() {
        val input = """
            const state = { isPremium: false, theme: "dark" };
            if (!isPremium) { showPaywall(); }
            isPremium = false;
            if (!isVip) { showAd(); }
        """.trimIndent()

        val first = JsGatePatcher.rewrite(input, listOf("isPremium", "isVip"))
        assertTrue(first.edits > 0)
        assertTrue(first.text.contains("theme: \"dark\""))
        assertTrue(first.text.contains("showPaywall()"))
        assertFalse(first.text.contains("if (!isPremium)"))

        val second = JsGatePatcher.rewrite(first.text, listOf("isPremium", "isVip"))
        assertEquals(0, second.edits)
        assertEquals(first.text, second.text)
        assertTrue(second.applied.isEmpty())
    }

    @Test
    fun ternaryWithStringInConditionIsNotCorrupted() {
        // The condition contains a string literal: the ternary rewrite must
        // never re-emit masked placeholder chars into the output bundle.
        val input = """isPremium = getFlag("premium_vip") ? !0 : !1;"""
        val result = JsGatePatcher.rewrite(input, listOf("isPremium"))
        assertFalse(result.text.contains('\u0001'))
        assertTrue(
            result.text == input ||
                result.text == """isPremium = getFlag("premium_vip") ? !0 : true;"""
        )
    }

    @Test
    fun ternaryWithCommentInConditionIsNotCorrupted() {
        val input = """isPremium = /* gate */ cond ? !0 : !1;"""
        val result = JsGatePatcher.rewrite(input, listOf("isPremium"))
        assertFalse(result.text.contains('\u0001'))
        assertTrue(
            result.text == input ||
                result.text == """isPremium = /* gate */ cond ? !0 : true;"""
        )
    }

    @Test
    fun identifiersAreCaseSensitive() {
        val input = """
            ISPREMIUM = false;
            isPremium = false;
        """.trimIndent()
        val result = JsGatePatcher.rewrite(input, listOf("isPremium"))
        assertTrue(result.text.contains("ISPREMIUM = false;"))
        assertTrue(result.text.contains("isPremium = true;"))
        assertEquals(1, result.edits)
    }

    @Test
    fun comparisonWithCallSuffixIsRewritten() {
        val input = """if (isPremium() === false) { paywall(); }"""
        val result = JsGatePatcher.rewrite(input, listOf("isPremium"))
        assertEquals("""if (false) { paywall(); }""", result.text)
        assertEquals(1, result.edits)
    }

    @Test
    fun multipleTokenEditsWithDifferentLengthsKeepQuotedKeysAligned() {
        val input = """isPremium = x ? false : true; const cfg = { "isVip": false, "isPremium": false };"""
        val result = JsGatePatcher.rewrite(input, listOf("isPremium", "isVip"))
        assertEquals(
            """isPremium = x ? true : true; const cfg = { "isVip": true, "isPremium": true };""",
            result.text
        )
        assertEquals(3, result.edits)
    }

    @Test
    fun repeatedQuotedKeysRemainAlignedAfterShrinkingAndGrowingEdits() {
        val repeated = """const cfg = { "isPremium": false, a: 1, "isPremium": !1, b: 2, "isPremium": false };"""
        val repeatedResult = JsGatePatcher.rewrite(repeated, listOf("isPremium"))
        assertEquals(
            """const cfg = { "isPremium": true, a: 1, "isPremium": true, b: 2, "isPremium": true };""",
            repeatedResult.text
        )
        assertEquals(3, repeatedResult.edits)

        val grown = """if (isPremium === false) {} const cfg = { "isPremium": false };"""
        val grownResult = JsGatePatcher.rewrite(grown, listOf("isPremium"))
        assertEquals(
            """if (false) {} const cfg = { "isPremium": true };""",
            grownResult.text
        )
        assertEquals(2, grownResult.edits)
    }

    @Test
    fun rewritesChainedMemberAccessAndCallChainGates() {
        val input = """
            if (!state.user.isPro) { lock(); }
            state.user.isPro = false;
            if (JSON.parse(raw).isPremium) { vip(); }
            obj.settings.isVip = false;
        """.trimIndent()

        val result = JsGatePatcher.rewrite(input, listOf("isPro", "isPremium", "isVip"))
        assertEquals(
            """
            if (false) { lock(); }
            state.user.isPro = true;
            if (true) { vip(); }
            obj.settings.isVip = true;
            """.trimIndent(),
            result.text
        )
        assertEquals(4, result.edits)
    }

    @Test
    fun rewritesFeatureFlagLookupsKeyedByToken() {
        val input = """
            const a = flags.getBoolean("isPremium", false);
            const b = cfg.isEnabled('isVip');
            const c = flags.getBoolean("theme", false);
            const d = other.getString("isPremium");
        """.trimIndent()

        val result = JsGatePatcher.rewrite(input, listOf("isPremium", "isVip"))
        assertEquals(
            """
            const a = true;
            const b = true;
            const c = flags.getBoolean("theme", false);
            const d = other.getString("isPremium");
            """.trimIndent(),
            result.text
        )
        assertEquals(2, result.edits)
    }

    @Test
    fun regexAndTemplateContentsAfterControlParenStayMasked() {
        // The regex legitimately follows `if (`; its contents (which look
        // like a gate assignment) must not be rewritten, and the real
        // assignment after it still flips.
        val input = """
            if (/isPremium = false/.test(s)) { mark(); }
            const t = `isPremium = false`;
            isPremium = false;
        """.trimIndent()

        val result = JsGatePatcher.rewrite(input, listOf("isPremium"))
        assertEquals(
            """
            if (/isPremium = false/.test(s)) { mark(); }
            const t = `isPremium = false`;
            isPremium = true;
            """.trimIndent(),
            result.text
        )
        assertEquals(1, result.edits)
    }
}
