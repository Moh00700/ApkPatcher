package com.apkpatcher.ui

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.max

/**
 * il2patch palette invariants: every theme keeps body text readable on the
 * page background and on its (opaque) dialog surface, button text readable
 * on the accent, and the accent itself visible on the page. Classic ships
 * both Dark and Light variants; named themes force their own.
 */
class ThemePaletteTest {

    private fun contrast(a: Color, b: Color): Float {
        val la = a.luminance()
        val lb = b.luminance()
        return (max(la, lb) + 0.05f) / (minOf(la, lb) + 0.05f)
    }

    private fun allPalettes(): List<Pair<String, Palette>> {
        val named = ThemeMode.entries
            .filter { it != ThemeMode.CLASSIC }
            .map { it.name to paletteFor(it, dark = true) }
        val classic = listOf(
            "CLASSIC/dark" to paletteFor(ThemeMode.CLASSIC, dark = true),
            "CLASSIC/light" to paletteFor(ThemeMode.CLASSIC, dark = false)
        )
        return classic + named
    }

    @Test
    fun textIsReadableOnEveryPalette() {
        for ((label, p) in allPalettes()) {
            assertTrue("$label body text", contrast(p.onSurface, p.bg) >= 7f)
            assertTrue("$label secondary text", contrast(p.onVariant, p.bg) >= 4.5f)
            assertTrue("$label text on dialog", contrast(p.onSurface, p.dialog) >= 7f)
            assertTrue("$label button text", contrast(p.onPrimary, p.primary) >= 4.5f)
            assertTrue("$label accent on bg", contrast(p.primary, p.bg) >= 3f)
        }
    }

    @Test
    fun dialogAndPageBackgroundsAreOpaque() {
        for ((label, p) in allPalettes()) {
            assertEquals("$label dialog alpha", 1f, p.dialog.alpha, 0f)
            assertEquals("$label bg alpha", 1f, p.bg.alpha, 0f)
        }
    }

    @Test
    fun darkFlagMatchesBackgroundAndNamedThemesForceTheirVariant() {
        for ((label, p) in allPalettes()) {
            assertEquals(label, p.dark, p.bg.luminance() < 0.4f)
        }
        // Named themes ignore the Dark/Light style argument entirely.
        for (mode in ThemeMode.entries.filter { it != ThemeMode.CLASSIC }) {
            assertEquals(mode.name, paletteFor(mode, dark = true), paletteFor(mode, dark = false))
        }
        // Classic follows the style argument: its two variants differ.
        assertNotEquals(
            paletteFor(ThemeMode.CLASSIC, dark = true),
            paletteFor(ThemeMode.CLASSIC, dark = false)
        )
    }

    @Test
    fun schemeMapsPaletteTokens() {
        for ((label, p) in allPalettes()) {
            val scheme = paletteSchemeFor(
                if (label.startsWith("CLASSIC")) ThemeMode.CLASSIC
                else ThemeMode.valueOf(label),
                dark = p.dark
            )
            assertEquals("$label background", p.bg, scheme.background)
            assertEquals("$label surface", p.card, scheme.surface)
            assertEquals("$label surfaceVariant", p.card2, scheme.surfaceVariant)
            assertEquals("$label primary", p.primary, scheme.primary)
            assertEquals("$label onPrimary", p.onPrimary, scheme.onPrimary)
            assertEquals("$label dialog surface", p.dialog, scheme.surfaceContainerHigh)
            assertEquals("$label outline", p.border, scheme.outline)
        }
    }
}
