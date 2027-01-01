package com.apkpatcher.ui.theme

import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.lerp
import com.apkpatcher.ui.ThemeMode

/**
 * One colour theme, mirroring il2patch's Palette data exactly: page
 * background (bgEnd != bg = soft diagonal gradient), card fills, border,
 * accent pair, text pair, selection container and the opaque dialog colour.
 * Every theme follows the Dark/Light/System style chips: palettes authored
 * in the requested mode are used as-is, the opposite mode is derived from
 * the palette's own colours by [variantFor].
 */
internal data class Palette(
    val bg: Color, val bgEnd: Color,
    val card: Color, val card2: Color,
    val border: Color,
    val primary: Color, val onPrimary: Color,
    val onSurface: Color, val onVariant: Color,
    val primaryContainer: Color,
    val dialog: Color,
    val dark: Boolean
)

/** Builds a scheme from one palette (il2patch colour mapping). */
private fun paletteScheme(p: Palette): androidx.compose.material3.ColorScheme {
    val error = if (p.dark) Color(0xFFF2B8B5) else Color(0xFFB3261E)
    val onError = if (p.dark) Color(0xFF601410) else Color(0xFFFFFFFF)
    val errorContainer = if (p.dark) Color(0xFF3D2323) else Color(0xFFFDECEA)
    val onErrorContainer = if (p.dark) error else Color(0xFF93000A)
    // inversePrimary sits on inverseSurface (Snackbars): in dark schemes
    // inverseSurface is the light onSurface, so the (pastel) primary must
    // be darkened to stay readable on it; in light schemes it is the dark
    // onSurface, so the primary must be lightened. Using the raw primary
    // failed contrast on that surface in both modes.
    val inversePrimary = if (p.dark) {
        lerp(p.primary, Color.Black, 0.6f)
    } else {
        lerp(p.primary, Color.White, 0.6f)
    }
    val scheme = if (p.dark) {
        darkColorScheme(
            primary = p.primary, onPrimary = p.onPrimary,
            primaryContainer = p.primaryContainer, onPrimaryContainer = p.onSurface,
            secondary = p.card2, onSecondary = p.onSurface,
            secondaryContainer = p.card, onSecondaryContainer = p.onSurface,
            tertiary = p.primary, onTertiary = p.onPrimary,
            tertiaryContainer = p.primaryContainer, onTertiaryContainer = p.onSurface,
            background = p.bg, onBackground = p.onSurface,
            surface = p.card, onSurface = p.onSurface,
            surfaceVariant = p.card2, onSurfaceVariant = p.onVariant,
            outline = p.border, outlineVariant = p.border,
            surfaceDim = p.bg, surfaceBright = p.card2,
            surfaceContainerLowest = p.bg, surfaceContainerLow = p.card,
            surfaceContainer = p.card, surfaceContainerHigh = p.dialog,
            surfaceContainerHighest = p.card2,
            scrim = Color.Black,
            inverseSurface = p.onSurface, inverseOnSurface = p.bg, inversePrimary = inversePrimary,
            error = error, onError = onError,
            errorContainer = errorContainer, onErrorContainer = onErrorContainer
        )
    } else {
        lightColorScheme(
            primary = p.primary, onPrimary = p.onPrimary,
            primaryContainer = p.primaryContainer, onPrimaryContainer = p.onSurface,
            secondary = p.card2, onSecondary = p.onSurface,
            secondaryContainer = p.card, onSecondaryContainer = p.onSurface,
            tertiary = p.primary, onTertiary = p.onPrimary,
            tertiaryContainer = p.primaryContainer, onTertiaryContainer = p.onSurface,
            background = p.bg, onBackground = p.onSurface,
            surface = p.card, onSurface = p.onSurface,
            surfaceVariant = p.card2, onSurfaceVariant = p.onVariant,
            outline = p.border, outlineVariant = p.border,
            surfaceDim = p.bg, surfaceBright = p.card2,
            surfaceContainerLowest = p.bg, surfaceContainerLow = p.card,
            surfaceContainer = p.card, surfaceContainerHigh = p.dialog,
            surfaceContainerHighest = p.card2,
            scrim = Color.Black,
            inverseSurface = p.onSurface, inverseOnSurface = p.bg, inversePrimary = inversePrimary,
            error = error, onError = onError,
            errorContainer = errorContainer, onErrorContainer = onErrorContainer
        )
    }
    return scheme
}

// Classic (il2patch UiStyle hard-coded values): Dark = #2B2B2B page with
// #242424/#303030 cards; Light = white page with pastel cards.
private val ClassicDarkPalette = Palette(
    bg = Color(0xFF2B2B2B), bgEnd = Color(0xFF2B2B2B),
    card = Color(0xFF242424), card2 = Color(0xFF303030),
    border = Color(0xFF3D3D3D), primary = Color(0xFFC4B5FD), onPrimary = Color(0xFF1E1B2E),
    onSurface = Color(0xFFE8E8E8), onVariant = Color(0xFFBFBFBF),
    primaryContainer = Color(0xFF303030), dialog = Color(0xFF303030), dark = true
)
private val ClassicLightPalette = Palette(
    bg = Color(0xFFFFFFFF), bgEnd = Color(0xFFFFFFFF),
    card = Color(0xFFF2F0FA), card2 = Color(0xFFE8E0F5),
    border = Color(0xFFCFCFCF), primary = Color(0xFF4A44D6), onPrimary = Color(0xFFFFFFFF),
    onSurface = Color(0xFF1E1B2E), onVariant = Color(0xFF5A5A6A),
    primaryContainer = Color(0xFFE8E0FF), dialog = Color(0xFFE8E0F5), dark = false
)

// Named colour themes (il2patch Themes list, values unchanged). Glass and
// Frost use translucent cards over a gradient page; their dialog colour
// stays opaque.
private val GlassPalette = Palette(
    bg = Color(0xFF171B3D), bgEnd = Color(0xFF0E4452),
    card = Color(0x1FFFFFFF), card2 = Color(0x33FFFFFF),
    border = Color(0x45FFFFFF), primary = Color(0xFF9ED8FF), onPrimary = Color(0xFF06243A),
    onSurface = Color(0xFFF4F7FF), onVariant = Color(0xFFC3CDE3),
    primaryContainer = Color(0x33FFFFFF), dialog = Color(0xFF232B52), dark = true
)
private val FrostPalette = Palette(
    bg = Color(0xFFE4ECFF), bgEnd = Color(0xFFF3E6FF),
    card = Color(0x99FFFFFF), card2 = Color(0xCCFFFFFF),
    border = Color(0x5596A0C8), primary = Color(0xFF4A5BD6), onPrimary = Color(0xFFFFFFFF),
    onSurface = Color(0xFF1B2140), onVariant = Color(0xFF50587A),
    primaryContainer = Color(0xCCFFFFFF), dialog = Color(0xFFF4F6FF), dark = false
)
private val MidnightPalette = Palette(
    bg = Color(0xFF000000), bgEnd = Color(0xFF000000),
    card = Color(0xFF0E0E0E), card2 = Color(0xFF1A1A1A),
    border = Color(0xFF2A2A2A), primary = Color(0xFF8AB4FF), onPrimary = Color(0xFF00122E),
    onSurface = Color(0xFFEDEDED), onVariant = Color(0xFF9A9A9A),
    primaryContainer = Color(0xFF1A1A1A), dialog = Color(0xFF141414), dark = true
)
private val OceanPalette = Palette(
    bg = Color(0xFF0B1E2D), bgEnd = Color(0xFF0A2E3E),
    card = Color(0xFF112B3E), card2 = Color(0xFF17384F),
    border = Color(0xFF24506B), primary = Color(0xFF5EEAD4), onPrimary = Color(0xFF04201C),
    onSurface = Color(0xFFE6F4F8), onVariant = Color(0xFF9FBCC9),
    primaryContainer = Color(0xFF17384F), dialog = Color(0xFF133247), dark = true
)
private val ForestPalette = Palette(
    bg = Color(0xFF101A14), bgEnd = Color(0xFF101A14),
    card = Color(0xFF16251C), card2 = Color(0xFF1E3326),
    border = Color(0xFF2F4D3A), primary = Color(0xFF86EFAC), onPrimary = Color(0xFF05210F),
    onSurface = Color(0xFFE7F3EA), onVariant = Color(0xFFA5BFAE),
    primaryContainer = Color(0xFF1E3326), dialog = Color(0xFF1A2D21), dark = true
)
private val SunsetPalette = Palette(
    bg = Color(0xFF1F1420), bgEnd = Color(0xFF2E1A16),
    card = Color(0xFF2A1B2B), card2 = Color(0xFF38222F),
    border = Color(0xFF54343F), primary = Color(0xFFFFA77A), onPrimary = Color(0xFF2E1100),
    onSurface = Color(0xFFF7E9E4), onVariant = Color(0xFFCDB0A8),
    primaryContainer = Color(0xFF38222F), dialog = Color(0xFF331F2F), dark = true
)
private val CyberPalette = Palette(
    bg = Color(0xFF0A0A12), bgEnd = Color(0xFF0A0A12),
    card = Color(0xFF12121F), card2 = Color(0xFF1B1B2E),
    border = Color(0xFF3A1F4F), primary = Color(0xFF00F0FF), onPrimary = Color(0xFF001418),
    onSurface = Color(0xFFEFEFFF), onVariant = Color(0xFFA9A9C8),
    primaryContainer = Color(0xFF1B1B2E), dialog = Color(0xFF171726), dark = true
)
private val SandPalette = Palette(
    bg = Color(0xFFFBF6EE), bgEnd = Color(0xFFFBF6EE),
    card = Color(0xFFF1E8D8), card2 = Color(0xFFE8DCC6),
    border = Color(0xFFD6C7AA), primary = Color(0xFF8A4B14), onPrimary = Color(0xFFFFFFFF),
    onSurface = Color(0xFF2B2216), onVariant = Color(0xFF6B5B44),
    primaryContainer = Color(0xFFE8DCC6), dialog = Color(0xFFFBF6EE), dark = false
)
private val MintPalette = Palette(
    bg = Color(0xFFF2FBF6), bgEnd = Color(0xFFF2FBF6),
    card = Color(0xFFE0F3E8), card2 = Color(0xFFCDE9D9),
    border = Color(0xFFB5D7C4), primary = Color(0xFF0F766E), onPrimary = Color(0xFFFFFFFF),
    onSurface = Color(0xFF10261E), onVariant = Color(0xFF456458),
    primaryContainer = Color(0xFFCDE9D9), dialog = Color(0xFFF2FBF6), dark = false
)

/** Nord — cool arctic blue-gray surfaces with an icy blue accent. */
private val NordPalette = Palette(
    bg = Color(0xFF0F1419), bgEnd = Color(0xFF0F1419),
    card = Color(0xFF1A2129), card2 = Color(0xFF24303C),
    border = Color(0xFF3B4A5A), primary = Color(0xFF88C0D0), onPrimary = Color(0xFF0B1B20),
    onSurface = Color(0xFFECEFF4), onVariant = Color(0xFFA7B4C2),
    primaryContainer = Color(0xFF24303C), dialog = Color(0xFF24303C), dark = true
)

/** Aurora — deep night sky surfaces with a violet accent. */
private val AuroraPalette = Palette(
    bg = Color(0xFF0B0F1A), bgEnd = Color(0xFF0B0F1A),
    card = Color(0xFF131A2B), card2 = Color(0xFF1C2540),
    border = Color(0xFF33406A), primary = Color(0xFFB18CFF), onPrimary = Color(0xFF160B2E),
    onSurface = Color(0xFFEEF0FF), onVariant = Color(0xFFA8B0D0),
    primaryContainer = Color(0xFF1C2540), dialog = Color(0xFF1C2540), dark = true
)


/** Ink — true high-contrast monochrome: pure black page, white accent. */
private val InkPalette = Palette(
    bg = Color(0xFF000000), bgEnd = Color(0xFF000000),
    card = Color(0xFF0A0A0A), card2 = Color(0xFF171717),
    border = Color(0xFF8A8A8A), primary = Color(0xFFFFFFFF), onPrimary = Color(0xFF000000),
    onSurface = Color(0xFFFFFFFF), onVariant = Color(0xFFEDEDED),
    primaryContainer = Color(0xFF262626), dialog = Color(0xFF000000), dark = true
)

/** Dracula — purple-tinged night theme (draculatheme.com palette). */
private val DraculaPalette = Palette(
    bg = Color(0xFF282A36), bgEnd = Color(0xFF21222C),
    card = Color(0xFF343746), card2 = Color(0xFF44475A),
    border = Color(0xFF6272A4), primary = Color(0xFFBD93F9), onPrimary = Color(0xFF282A36),
    onSurface = Color(0xFFF8F8F2), onVariant = Color(0xFFB8BDD6),
    primaryContainer = Color(0xFF44475A), dialog = Color(0xFF21222C), dark = true
)

/** The palette for a theme in the requested Dark/Light variant. Classic
 *  ships both authored variants; named themes ship one authored variant
 *  and derive the opposite with [variantFor], so the style chips apply
 *  to every theme. */
internal fun paletteFor(mode: ThemeMode, dark: Boolean): Palette {
    val base = when (mode) {
        ThemeMode.CLASSIC -> if (dark) ClassicDarkPalette else ClassicLightPalette
        ThemeMode.GLASS -> GlassPalette
        ThemeMode.FROST -> FrostPalette
        ThemeMode.MIDNIGHT -> MidnightPalette
        ThemeMode.OCEAN -> OceanPalette
        ThemeMode.FOREST -> ForestPalette
        ThemeMode.SUNSET -> SunsetPalette
        ThemeMode.CYBER -> CyberPalette
        ThemeMode.SAND -> SandPalette
        ThemeMode.MINT -> MintPalette
        ThemeMode.NORD -> NordPalette
        ThemeMode.AURORA -> AuroraPalette
        ThemeMode.INK -> InkPalette
        ThemeMode.DRACULA -> DraculaPalette
    }
    return variantFor(base, dark)
}

/**
 * Derives the opposite-mode variant of [p] from its own colours when the
 * requested mode differs from the authored one. Surfaces swap through the
 * palette's text colour (bg becomes the old onSurface and vice versa, with
 * card/card2/border tinted between the two), the accent is shifted toward
 * the new page colour until it stays readable on it (darkened 65% toward
 * the old dark bg for light variants, lightened 35% toward the old light
 * bg for dark variants), and translucent card alphas (Glass/Frost) are
 * preserved. The dialog surface always stays opaque. Contrast of every
 * derived pair is pinned by ThemePaletteTest.
 */
private fun variantFor(p: Palette, dark: Boolean): Palette {
    if (p.dark == dark) return p
    fun Color.withAlphaOf(other: Color): Color = copy(alpha = other.alpha)
    val card2 = lerp(p.onSurface, p.bg, 0.20f).withAlphaOf(p.card2)
    return if (dark) {
        Palette(
            bg = p.onSurface, bgEnd = p.onSurface,
            card = lerp(p.onSurface, p.bg, 0.10f).withAlphaOf(p.card),
            card2 = card2,
            border = lerp(p.onSurface, p.bg, 0.35f).withAlphaOf(p.border),
            primary = lerp(p.primary, p.bg, 0.35f),
            onPrimary = p.onSurface,
            onSurface = p.bg,
            onVariant = lerp(p.bg, p.onVariant, 0.35f),
            primaryContainer = card2,
            dialog = card2.copy(alpha = 1f),
            dark = true
        )
    } else {
        Palette(
            bg = p.onSurface, bgEnd = p.onSurface,
            card = lerp(p.onSurface, p.bg, 0.10f).withAlphaOf(p.card),
            card2 = card2,
            border = lerp(p.onSurface, p.bg, 0.35f).withAlphaOf(p.border),
            primary = lerp(p.primary, p.bg, 0.65f),
            onPrimary = Color.White,
            onSurface = p.bg,
            onVariant = lerp(p.bg, p.onVariant, 0.35f),
            primaryContainer = card2,
            dialog = card2.copy(alpha = 1f),
            dark = false
        )
    }
}

/** Returns the real brand scheme for a theme and Dark/Light style. */
internal fun paletteSchemeFor(mode: ThemeMode, dark: Boolean): androidx.compose.material3.ColorScheme =
    paletteScheme(paletteFor(mode, dark))

/** Page background brush: a soft top-left to bottom-right gradient when the
 *  palette defines two background colours, otherwise the solid colour. */
internal fun paletteBackgroundBrush(mode: ThemeMode, dark: Boolean): Brush {
    val p = paletteFor(mode, dark)
    return if (p.bg == p.bgEnd) {
        SolidColor(p.bg)
    } else {
        Brush.linearGradient(listOf(p.bg, p.bgEnd), start = Offset.Zero, end = Offset.Infinite)
    }
}

