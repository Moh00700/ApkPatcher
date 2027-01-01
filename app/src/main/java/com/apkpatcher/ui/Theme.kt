package com.apkpatcher.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import android.provider.Settings
import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.spring
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Density
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import androidx.core.graphics.drawable.toDrawable
import androidx.core.view.WindowCompat
import com.apkpatcher.R
import androidx.annotation.StringRes
import kotlin.math.roundToInt

// Semantic badge colors for finding types (theme-aware, see below).
// Each semantic color has a neon dark-theme variant (the original values)
// and a darker light-theme variant: the neon values have poor contrast on
// the light schemes' near-white surfaces.
private val AccentDark = Color(0xFF00E5FF)
private val AccentLight = Color(0xFF0B5A70)
private val GoldDark = Color(0xFFFFD54F)
private val GoldLight = Color(0xFF92400E)
private val RedDark = Color(0xFFFF8595)
private val RedLight = Color(0xFFB91C1C)
private val GreenDark = Color(0xFF00E676)
private val GreenLight = Color(0xFF166534)
private val BlueDark = Color(0xFF6EA8FF)
private val BlueLight = Color(0xFF1E40AF)
private val OrangeDark = Color(0xFFFF9100)
private val OrangeLight = Color(0xFF9A3412)
private val PurpleDark = Color(0xFFC4B5FD)
private val PurpleLight = Color(0xFF5B21B6)
private val TealDark = Color(0xFF2DD4BF)
private val TealLight = Color(0xFF115E59)
private val PinkDark = Color(0xFFFF8FBB)
private val PinkLight = Color(0xFF9D174D)
private val IndigoDark = Color(0xFFA5B4FC)
private val IndigoLight = Color(0xFF4338CA)
private val LimeDark = Color(0xFFCDDC39)
private val LimeLight = Color(0xFF3F6212)

/** True when the currently applied scheme is one of the light variants. */
@Composable
private fun isLightSemanticScheme(): Boolean =
    MaterialTheme.colorScheme.background.luminance() > 0.45f

@Composable
internal fun accentColor(): Color = if (isLightSemanticScheme()) AccentLight else AccentDark

@Composable
internal fun goldColor(): Color = if (isLightSemanticScheme()) GoldLight else GoldDark

@Composable
internal fun redColor(): Color = if (isLightSemanticScheme()) RedLight else RedDark

@Composable
internal fun greenColor(): Color = if (isLightSemanticScheme()) GreenLight else GreenDark

@Composable
internal fun blueColor(): Color = if (isLightSemanticScheme()) BlueLight else BlueDark

@Composable
internal fun orangeColor(): Color = if (isLightSemanticScheme()) OrangeLight else OrangeDark

@Composable
internal fun purpleColor(): Color = if (isLightSemanticScheme()) PurpleLight else PurpleDark

@Composable
internal fun tealColor(): Color = if (isLightSemanticScheme()) TealLight else TealDark

@Composable
internal fun pinkColor(): Color = if (isLightSemanticScheme()) PinkLight else PinkDark

@Composable
internal fun indigoColor(): Color = if (isLightSemanticScheme()) IndigoLight else IndigoDark

@Composable
internal fun limeColor(): Color = if (isLightSemanticScheme()) LimeLight else LimeDark

/**
 * Content color that stays readable on a saturated semantic container
 * (buttons, checkboxes): near-black ink on bright containers, white on
 * dark ones. Replaces per-site hardcoded on-colors that broke in themes
 * where the container flips light/dark.
 */
@Composable
internal fun contrastingContentColor(container: Color): Color =
    if (container.luminance() > 0.35f) Color(0xFF1E1B2E) else Color.White

/** JetBrains Mono for code/paths/evidence. */
internal val JetBrainsMonoFontFamily = FontFamily(
    Font(R.font.jetbrains_mono_regular, FontWeight.Normal),
    Font(R.font.jetbrains_mono_bold, FontWeight.SemiBold),
    Font(R.font.jetbrains_mono_bold, FontWeight.Bold)
)

enum class ThemeMode(@StringRes val labelRes: Int) {
    CLASSIC(R.string.theme_classic),
    GLASS(R.string.theme_glass),
    FROST(R.string.theme_frost),
    MIDNIGHT(R.string.theme_midnight),
    OCEAN(R.string.theme_ocean),
    FOREST(R.string.theme_forest),
    SUNSET(R.string.theme_sunset),
    CYBER(R.string.theme_cyber),
    SAND(R.string.theme_sand),
    MINT(R.string.theme_mint),
    NORD(R.string.theme_nord),
    AURORA(R.string.theme_aurora)
}

fun ThemeMode.displayName(): String = when (this) {
    ThemeMode.CLASSIC -> "Classic"
    ThemeMode.GLASS -> "Glass"
    ThemeMode.FROST -> "Frost"
    ThemeMode.MIDNIGHT -> "Midnight"
    ThemeMode.OCEAN -> "Ocean"
    ThemeMode.FOREST -> "Forest"
    ThemeMode.SUNSET -> "Sunset"
    ThemeMode.CYBER -> "Cyber"
    ThemeMode.SAND -> "Sand"
    ThemeMode.MINT -> "Mint"
    ThemeMode.NORD -> "Nord"
    ThemeMode.AURORA -> "Aurora"
}

enum class ThemeStyle(@StringRes val labelRes: Int) {
    DARK(R.string.theme_style_dark),
    LIGHT(R.string.theme_style_light),
    SYSTEM(R.string.theme_style_system)
}

fun ThemeStyle.displayName(): String = when (this) {
    ThemeStyle.DARK -> "Dark"
    ThemeStyle.LIGHT -> "Light"
    ThemeStyle.SYSTEM -> "System"
}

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

// il2patch design-token radii: compact controls 10, fields 14, pills and
// accent cards 20, cards 24, dialogs and pill buttons 28. Call sites also
// set explicit radii from the same tokens.
private val AppShapes = Shapes(
    extraSmall = RoundedCornerShape(10.dp),
    small = RoundedCornerShape(14.dp),
    medium = RoundedCornerShape(20.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(28.dp)
)

internal val SpaceGroteskFontFamily = FontFamily(
    Font(R.font.space_grotesk_bold, FontWeight.Bold),
    Font(R.font.space_grotesk_bold, FontWeight.ExtraBold),
    Font(R.font.space_grotesk_bold, FontWeight.Black)
)

private val ManropeFontFamily = FontFamily(
    Font(R.font.manrope_regular, FontWeight.Normal),
    Font(R.font.manrope_semibold, FontWeight.Medium),
    Font(R.font.manrope_semibold, FontWeight.SemiBold),
    Font(R.font.manrope_bold, FontWeight.Bold),
    Font(R.font.manrope_extrabold, FontWeight.ExtraBold)
)

private val AppTypography: Typography = Typography().let { base ->
    Typography(
        displayLarge = base.displayLarge.copy(fontFamily = SpaceGroteskFontFamily),
        displayMedium = base.displayMedium.copy(fontFamily = SpaceGroteskFontFamily),
        displaySmall = base.displaySmall.copy(fontFamily = SpaceGroteskFontFamily),
        headlineLarge = base.headlineLarge.copy(fontFamily = SpaceGroteskFontFamily),
        headlineMedium = base.headlineMedium.copy(fontFamily = SpaceGroteskFontFamily),
        headlineSmall = base.headlineSmall.copy(fontFamily = SpaceGroteskFontFamily),
        titleLarge = base.titleLarge.copy(
            fontFamily = SpaceGroteskFontFamily,
            fontWeight = FontWeight.Bold,
            letterSpacing = (-0.01).em
        ),
        titleMedium = base.titleMedium.copy(
            fontFamily = SpaceGroteskFontFamily,
            fontWeight = FontWeight.Bold
        ),
        titleSmall = base.titleSmall.copy(
            fontFamily = SpaceGroteskFontFamily,
            fontWeight = FontWeight.Bold
        ),
        // Type pairing: Space Grotesk Bold headings, Manrope body/labels.
        // Body stays Normal so long evidence, log and report passages read
        // comfortably and the bold headings carry the visual hierarchy;
        // interactive labels sit at Medium/SemiBold for emphasis.
        bodyLarge = base.bodyLarge.copy(
            fontFamily = ManropeFontFamily,
            fontWeight = FontWeight.Normal,
            lineHeight = 18.4.sp
        ),
        bodyMedium = base.bodyMedium.copy(
            fontFamily = ManropeFontFamily,
            fontWeight = FontWeight.Normal,
            lineHeight = 16.1.sp
        ),
        bodySmall = base.bodySmall.copy(
            fontFamily = ManropeFontFamily,
            fontWeight = FontWeight.Normal,
            lineHeight = 14.4.sp
        ),
        labelLarge = base.labelLarge.copy(
            fontFamily = ManropeFontFamily,
            fontWeight = FontWeight.SemiBold
        ),
        labelMedium = base.labelMedium.copy(
            fontFamily = ManropeFontFamily,
            fontWeight = FontWeight.SemiBold
        ),
        labelSmall = base.labelSmall.copy(
            fontFamily = ManropeFontFamily,
            fontWeight = FontWeight.Normal
        )
    )
}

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

@Composable
fun ApkPatcherTheme(
    mode: ThemeMode = ThemeMode.CLASSIC,
    style: ThemeStyle = ThemeStyle.DARK,
    dynamicColor: Boolean = false,
    textSizePercent: Int = 100,
    content: @Composable () -> Unit
) {
    val resolvedStyle = if (style == ThemeStyle.SYSTEM) {
        if (isSystemInDarkTheme()) ThemeStyle.DARK else ThemeStyle.LIGHT
    } else {
        style
    }
    // Dynamic color (Android 12+ wallpaper palette) overrides the brand
    // palettes when enabled; otherwise the resolved Dark/Light/System
    // style picks each palette's dark or light variant.
    val context = LocalContext.current
    val dynamicScheme = if (dynamicColor && android.os.Build.VERSION.SDK_INT >= 31) {
        if (resolvedStyle == ThemeStyle.DARK) {
            dynamicDarkColorScheme(context)
        } else {
            dynamicLightColorScheme(context)
        }
    } else {
        null
    }
    val dark = resolvedStyle == ThemeStyle.DARK
    val scheme = dynamicScheme ?: paletteSchemeFor(mode, dark)
    val view = LocalView.current
    val activity = view.context as? android.app.Activity

    SideEffect {
        activity?.window?.apply {
            // Match the decor background to the active scheme so edge-to-edge
            // bars and the first frame never flash a black or mismatched
            // windowBackground before Compose paints.
            setBackgroundDrawable(
                android.graphics.Color.argb(
                    (scheme.background.alpha * 255f).roundToInt().coerceIn(0, 255),
                    (scheme.background.red * 255f).roundToInt().coerceIn(0, 255),
                    (scheme.background.green * 255f).roundToInt().coerceIn(0, 255),
                    (scheme.background.blue * 255f).roundToInt().coerceIn(0, 255)
                ).toDrawable()
            )
            // Edge-to-edge (enableEdgeToEdge in MainActivity) draws behind
            // transparent bars; statusBarColor/navigationBarColor are
            // deprecated and ignored on targetSdk 35, so only the icon
            // appearance needs to follow the scheme.
            val controller = WindowCompat.getInsetsController(this, view)
            val lightBars = scheme.background.luminance() > 0.45f
            controller.isAppearanceLightStatusBars = lightBars
            controller.isAppearanceLightNavigationBars = lightBars
        }
    }

    val baseDensity = LocalDensity.current
    val fontScale = (textSizePercent.coerceIn(80, 130) / 100f).let {
        baseDensity.fontScale * it
    }
    CompositionLocalProvider(
        LocalDensity provides Density(baseDensity.density, fontScale)
    ) {
        MaterialTheme(colorScheme = scheme, shapes = AppShapes, typography = AppTypography, content = content)
    }
}

/** Tabular numbers for counters/timers: digits keep a fixed width so
 *  ticking values do not jitter horizontally. Apply to Manrope numeric
 *  status lines; JetBrains Mono faces are already monospaced. */
internal val TnumTextStyle = TextStyle(fontFeatureSettings = "tnum")

/** True when the system animator scale is 0 ("Remove animations"). */
@Composable
internal fun rememberMotionEnabled(): Boolean {
    val context = LocalContext.current
    return remember(context) {
        runCatching {
            Settings.Global.getFloat(
                context.contentResolver,
                Settings.Global.ANIMATOR_DURATION_SCALE,
                1f
            ) > 0f
        }.getOrDefault(true)
    }
}

/** Shared expressive spring (damping 0.8): slightly under-damped settle
 *  for presses, pills and content-size changes. When motion is removed,
 *  collapses to an effectively instant spring. */
@Composable
internal fun <T> rememberAppSpring(): FiniteAnimationSpec<T> {
    val motionEnabled = rememberMotionEnabled()
    return remember(motionEnabled) {
        if (motionEnabled) {
            spring(
                dampingRatio = 0.8f,
                stiffness = Spring.StiffnessMediumLow
            )
        } else {
            spring(dampingRatio = 1f, stiffness = Spring.StiffnessHigh * 4f)
        }
    }
}

/** Effects-tier spring (no bounce): colour/alpha/rotation transitions
 *  that should settle directly without spatial overshoot. Collapses to
 *  an instant spring when system animations are removed. */
@Composable
internal fun <T> rememberAppEffectsSpring(): FiniteAnimationSpec<T> {
    val motionEnabled = rememberMotionEnabled()
    return remember(motionEnabled) {
        if (motionEnabled) {
            spring(
                dampingRatio = Spring.DampingRatioNoBouncy,
                stiffness = Spring.StiffnessMedium
            )
        } else {
            spring(dampingRatio = 1f, stiffness = Spring.StiffnessHigh * 4f)
        }
    }
}
