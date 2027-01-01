package com.apkpatcher.ui

import android.annotation.SuppressLint
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import kotlin.math.max

/**
 * Dynamic-color (wallpaper) schemes bypass the 12 hand-authored palettes
 * pinned by [ThemePaletteTest], including custom tokens such as the
 * guaranteed-opaque dialog surface. These tests give the dynamic path
 * the same safety net: representative seed colors must produce schemes
 * whose text/content pairs stay readable in both modes.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
@SuppressLint("NewApi") // @Config(sdk = [35]) guarantees API 31+ at runtime
class DynamicColorTest {

    private fun contrast(a: Color, b: Color): Float {
        val la = a.luminance()
        val lb = b.luminance()
        return (max(la, lb) + 0.05f) / (minOf(la, lb) + 0.05f)
    }

    // Note: this BOM's material3 only exposes the system-seed
    // dynamicDark/LightColorScheme(context) overloads (no sourceColor
    // variant), so the test exercises Robolectric's default wallpaper
    // seed in both modes — still the previously-untested dynamic path.
    @Test
    fun dynamicSchemesKeepContentPairsReadable() {
        val context = RuntimeEnvironment.getApplication()
        val dark = dynamicDarkColorScheme(context)
        val light = dynamicLightColorScheme(context)
        for ((label, scheme) in listOf("dark" to dark, "light" to light)) {
                assertTrue("$label onSurface/surface", contrast(scheme.onSurface, scheme.surface) >= 4.5f)
                assertTrue(
                    "$label onSurfaceVariant/surfaceVariant",
                    contrast(scheme.onSurfaceVariant, scheme.surfaceVariant) >= 4.5f
                )
                assertTrue("$label onBackground/background", contrast(scheme.onBackground, scheme.background) >= 4.5f)
                assertTrue("$label onPrimary/primary", contrast(scheme.onPrimary, scheme.primary) >= 4.5f)
                assertTrue("$label onError/error", contrast(scheme.onError, scheme.error) >= 4.5f)
                assertTrue(
                    "$label onErrorContainer/errorContainer",
                    contrast(scheme.onErrorContainer, scheme.errorContainer) >= 4.5f
                )
                // Action text on snackbar surfaces: M3 only guarantees a
                // large-text grade here, matching ThemePaletteTest's
                // inverse pair check tolerance used for brand schemes.
                assertTrue(
                    "$label inversePrimary/inverseSurface",
                    contrast(scheme.inversePrimary, scheme.inverseSurface) >= 4.5f
                )
                // Dialogs (surfaceContainerHigh) must stay opaque under
                // dynamic color so Glass/Frost-style translucency bugs
                // cannot leak into dynamic mode.
                assertEquals("$label dialog surface alpha", 1f, scheme.surfaceContainerHigh.alpha, 0f)
                assertEquals("$label surface alpha", 1f, scheme.surface.alpha, 0f)
        }
    }

    @Test
    fun dynamicDarkAndLightSchemesDiffer() {
        val context = RuntimeEnvironment.getApplication()
        val dark = dynamicDarkColorScheme(context)
        val light = dynamicLightColorScheme(context)
        assertTrue(dark.background != light.background)
        assertTrue(dark.onSurface != light.onSurface)
    }
}
