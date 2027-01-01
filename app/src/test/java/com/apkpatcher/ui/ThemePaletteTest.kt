package com.apkpatcher.ui
import com.apkpatcher.ui.theme.paletteFor
import com.apkpatcher.ui.theme.paletteSchemeFor
import com.apkpatcher.ui.theme.Palette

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
 * both Dark and Light variants; named themes ship one authored variant —
 * the opposite is derived, and every derived pair must stay readable too.
 */
class ThemePaletteTest {

    private fun contrast(a: Color, b: Color): Float {
        val la = a.luminance()
        val lb = b.luminance()
        return (max(la, lb) + 0.05f) / (minOf(la, lb) + 0.05f)
    }

    private fun allPalettes(): List<Pair<String, Palette>> =
        ThemeMode.entries.flatMap { mode ->
            listOf(
                "${mode.name}/dark" to paletteFor(mode, dark = true),
                "${mode.name}/light" to paletteFor(mode, dark = false)
            )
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
    fun darkFlagMatchesBackgroundAndVariantsFollowStyle() {
        for ((label, p) in allPalettes()) {
            assertEquals(label, p.dark, p.bg.luminance() < 0.4f)
        }
        // Every theme now follows the style argument: Dark and Light
        // variants differ (authored for Classic, derived for named).
        for (mode in ThemeMode.entries) {
            assertNotEquals(
                "$mode dark/light variants must differ",
                paletteFor(mode, dark = true),
                paletteFor(mode, dark = false)
            )
        }
    }

    @Test
    fun inverseColorsStayReadableOnInverseSurface() {
        // Snackbars render inversePrimary (actions) and inverseOnSurface
        // (text) on inverseSurface; the raw primary failed this in both
        // modes (pastel-on-light in dark schemes, dark-on-dark in light).
        for ((label, p) in allPalettes()) {
            val mode = ThemeMode.valueOf(label.substringBefore('/'))
            val scheme = paletteSchemeFor(mode, dark = p.dark)
            assertTrue(
                "$label inversePrimary on inverseSurface",
                contrast(scheme.inversePrimary, scheme.inverseSurface) >= 4.5f
            )
            assertTrue(
                "$label inverseOnSurface on inverseSurface",
                contrast(scheme.inverseOnSurface, scheme.inverseSurface) >= 4.5f
            )
        }
    }

    @Test
    fun schemeMapsPaletteTokens() {
        for ((label, p) in allPalettes()) {
            val scheme = paletteSchemeFor(
                ThemeMode.valueOf(label.substringBefore('/')),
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
