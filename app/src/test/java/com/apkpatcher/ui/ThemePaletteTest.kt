package com.apkpatcher.ui

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.max

/**
 * Checks every brand palette in both Dark and Light variants so selection
 * containers and slider tracks stay visible and text stays legible.
 */
class ThemePaletteTest {

    private fun contrast(a: Color, b: Color): Float {
        val la = a.luminance()
        val lb = b.luminance()
        return (max(la, lb) + 0.05f) / (minOf(la, lb) + 0.05f)
    }

    @Test
    fun selectionContainersStandOutOfSurfaces() {
        for (mode in ThemeMode.entries) {
            for (dark in listOf(true, false)) {
                val scheme = paletteSchemeFor(mode, dark)
                val label = "${mode.name}/${if (dark) "dark" else "light"}"
                assertNotEquals("$label secondaryContainer", scheme.surface, scheme.secondaryContainer)
                assertNotEquals("$label primaryContainer", scheme.surfaceVariant, scheme.primaryContainer)
                assertTrue(
                    "$label onSurface contrast on secondaryContainer",
                    contrast(scheme.onSurface, scheme.secondaryContainer) >= 3f
                )
                assertTrue(
                    "$label onSurface contrast on primaryContainer",
                    contrast(scheme.onSurface, scheme.primaryContainer) >= 3f
                )
                assertEquals(
                    "$label background luminance matches style",
                    dark,
                    scheme.background.luminance() <= 0.45f
                )
            }
        }
    }
}
