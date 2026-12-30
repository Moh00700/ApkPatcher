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
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat
import com.apkpatcher.R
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

enum class ThemeMode { CLASSIC, GLASS, FROST, MIDNIGHT, OCEAN, FOREST, SUNSET, CYBER, SAND, MINT, NORD, AURORA }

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

enum class ThemeStyle { DARK, LIGHT, SYSTEM }

fun ThemeStyle.displayName(): String = when (this) {
    ThemeStyle.DARK -> "Dark"
    ThemeStyle.LIGHT -> "Light"
    ThemeStyle.SYSTEM -> "System"
}

/**
 * Builds a scheme from one palette (bg/card/card2/border/accent):
 * gray surfaces, tinted accent, dark/light text pairs. Every palette
 * ships dark and light variants so
 * the Dark/Light/System style chips apply to all themes.
 */
private fun paletteScheme(
    bg: Color, card: Color, card2: Color, border: Color,
    accent: Color, onAccent: Color, onSurface: Color, onVariant: Color,
    dark: Boolean
): androidx.compose.material3.ColorScheme {
    val error = if (dark) Color(0xFFF2B8B5) else Color(0xFFB3261E)
    // Tint the selection/track containers toward the accent so chips,
    // toggle states and slider tracks read clearly against the card surface.
    val selectedCard = lerp(card, accent, 0.24f)
    val selectedCard2 = lerp(card2, accent, 0.24f)
    val scheme = if (dark) {
        darkColorScheme(
            primary = accent, onPrimary = onAccent,
            primaryContainer = selectedCard2, onPrimaryContainer = onSurface,
            secondary = card2, onSecondary = onSurface,
            secondaryContainer = selectedCard, onSecondaryContainer = onSurface,
            tertiary = accent, onTertiary = onAccent,
            tertiaryContainer = selectedCard2, onTertiaryContainer = onSurface,
            background = bg, onBackground = onSurface,
            surface = card, onSurface = onSurface,
            surfaceVariant = card2, onSurfaceVariant = onVariant,
            outline = border, outlineVariant = border,
            surfaceDim = bg, surfaceBright = card2,
            surfaceContainerLowest = bg, surfaceContainerLow = card,
            surfaceContainer = card, surfaceContainerHigh = card2,
            surfaceContainerHighest = card2,
            scrim = Color.Black,
            inverseSurface = onSurface, inverseOnSurface = bg, inversePrimary = accent,
            error = error, onError = Color(0xFF601410),
            errorContainer = Color(0xFF3D2323), onErrorContainer = error
        )
    } else {
        lightColorScheme(
            primary = accent, onPrimary = onAccent,
            primaryContainer = selectedCard2, onPrimaryContainer = onSurface,
            secondary = card2, onSecondary = onSurface,
            secondaryContainer = selectedCard, onSecondaryContainer = onSurface,
            tertiary = accent, onTertiary = onAccent,
            tertiaryContainer = selectedCard2, onTertiaryContainer = onSurface,
            background = bg, onBackground = onSurface,
            surface = card, onSurface = onSurface,
            surfaceVariant = card2, onSurfaceVariant = onVariant,
            outline = border, outlineVariant = border,
            surfaceDim = bg, surfaceBright = card2,
            surfaceContainerLowest = bg, surfaceContainerLow = card,
            surfaceContainer = card, surfaceContainerHigh = card2,
            surfaceContainerHighest = card2,
            scrim = Color.Black,
            inverseSurface = onSurface, inverseOnSurface = bg, inversePrimary = accent,
            error = error, onError = Color(0xFFFFFFFF),
            errorContainer = Color(0xFFFDECEA), onErrorContainer = Color(0xFF93000A)
        )
    }
    return scheme
}

/** Classic dark — neutral grays with tonal lift: page darker than
 *  cards so surfaces read as raised (cards #303030/#3A3A3A on a #1E1E1E page). */
private val ClassicDark = paletteScheme(
    bg = Color(0xFF1E1E1E), card = Color(0xFF303030), card2 = Color(0xFF3A3A3A),
    border = Color(0xFF4A4A4A), accent = Color(0xFFC4B5FD), onAccent = Color(0xFF1E1B2E),
    onSurface = Color(0xFFE8E8E8), onVariant = Color(0xFFBFBFBF), dark = true
)

/** Classic light — white page, pastel cards, deep violet accent. */
private val ClassicLight = paletteScheme(
    bg = Color(0xFFFFFFFF), card = Color(0xFFF2F0FA), card2 = Color(0xFFE8E0F5),
    border = Color(0xFFCFCFCF), accent = Color(0xFF4A44D6), onAccent = Color(0xFFFFFFFF),
    onSurface = Color(0xFF1E1B2E), onVariant = Color(0xFF5A5A6A), dark = false
)

private val GlassDark = paletteScheme(
    bg = Color(0xFF171B3D), card = Color(0xFF232B52), card2 = Color(0xFF2C365E),
    border = Color(0x45FFFFFF), accent = Color(0xFF9ED8FF), onAccent = Color(0xFF06243A),
    onSurface = Color(0xFFF4F7FF), onVariant = Color(0xFFC3CDE3), dark = true
)

private val FrostLight = paletteScheme(
    bg = Color(0xFFE4ECFF), card = Color(0xFFFFFFFF), card2 = Color(0xFFE8E0FF),
    border = Color(0xFF96A0C8), accent = Color(0xFF4A5BD6), onAccent = Color(0xFFFFFFFF),
    onSurface = Color(0xFF1B2140), onVariant = Color(0xFF50587A), dark = false
)

private val MidnightDark = paletteScheme(
    bg = Color(0xFF000000), card = Color(0xFF0E0E0E), card2 = Color(0xFF1A1A1A),
    border = Color(0xFF2A2A2A), accent = Color(0xFF8AB4FF), onAccent = Color(0xFF00122E),
    onSurface = Color(0xFFEDEDED), onVariant = Color(0xFF9A9A9A), dark = true
)

private val OceanDark = paletteScheme(
    bg = Color(0xFF0B1E2D), card = Color(0xFF112B3E), card2 = Color(0xFF17384F),
    border = Color(0xFF24506B), accent = Color(0xFF5EEAD4), onAccent = Color(0xFF04201C),
    onSurface = Color(0xFFE6F4F8), onVariant = Color(0xFF9FBCC9), dark = true
)

private val ForestDark = paletteScheme(
    bg = Color(0xFF101A14), card = Color(0xFF16251C), card2 = Color(0xFF1E3326),
    border = Color(0xFF2F4D3A), accent = Color(0xFF86EFAC), onAccent = Color(0xFF05210F),
    onSurface = Color(0xFFE7F3EA), onVariant = Color(0xFFA5BFAE), dark = true
)

private val SunsetDark = paletteScheme(
    bg = Color(0xFF1F1420), card = Color(0xFF2A1B2B), card2 = Color(0xFF38222F),
    border = Color(0xFF54343F), accent = Color(0xFFFFA77A), onAccent = Color(0xFF2E1100),
    onSurface = Color(0xFFF7E9E4), onVariant = Color(0xFFCDB0A8), dark = true
)

private val CyberDark2 = paletteScheme(
    bg = Color(0xFF0A0A12), card = Color(0xFF12121F), card2 = Color(0xFF1B1B2E),
    border = Color(0xFF3A1F4F), accent = Color(0xFF00F0FF), onAccent = Color(0xFF001418),
    onSurface = Color(0xFFEFEFFF), onVariant = Color(0xFFA9A9C8), dark = true
)

private val SandLight = paletteScheme(
    bg = Color(0xFFFBF6EE), card = Color(0xFFF1E8D8), card2 = Color(0xFFE8DCC6),
    border = Color(0xFFD6C7AA), accent = Color(0xFF8A4B14), onAccent = Color(0xFFFFFFFF),
    onSurface = Color(0xFF2B2216), onVariant = Color(0xFF6B5B44), dark = false
)

private val MintLight = paletteScheme(
    bg = Color(0xFFF2FBF6), card = Color(0xFFE0F3E8), card2 = Color(0xFFCDE9D9),
    border = Color(0xFFB5D7C4), accent = Color(0xFF0F766E), onAccent = Color(0xFFFFFFFF),
    onSurface = Color(0xFF10261E), onVariant = Color(0xFF456458), dark = false
)

/** Nord — cool arctic blue-gray surfaces with an icy blue accent. */
private val NordDark = paletteScheme(
    bg = Color(0xFF0F1419), card = Color(0xFF1A2129), card2 = Color(0xFF24303C),
    border = Color(0xFF3B4A5A), accent = Color(0xFF88C0D0), onAccent = Color(0xFF0B1B20),
    onSurface = Color(0xFFECEFF4), onVariant = Color(0xFFA7B4C2), dark = true
)

/** Aurora — deep night sky surfaces with a violet accent. */
private val AuroraDark = paletteScheme(
    bg = Color(0xFF0B0F1A), card = Color(0xFF131A2B), card2 = Color(0xFF1C2540),
    border = Color(0xFF33406A), accent = Color(0xFFB18CFF), onAccent = Color(0xFF160B2E),
    onSurface = Color(0xFFEEF0FF), onVariant = Color(0xFFA8B0D0), dark = true
)

// Light/dark counterparts so the Dark/Light/System style applies to every
// palette, in the same hue family as its sibling variant.

private val GlassLight = paletteScheme(
    bg = Color(0xFFEAF2FF), card = Color(0xFFFFFFFF), card2 = Color(0xFFDCE9FF),
    border = Color(0xFFB9CBE8), accent = Color(0xFF1D4ED8), onAccent = Color(0xFFFFFFFF),
    onSurface = Color(0xFF17233F), onVariant = Color(0xFF54648A), dark = false
)

private val FrostDark = paletteScheme(
    bg = Color(0xFF0F1B33), card = Color(0xFF16263F), card2 = Color(0xFF1E3352),
    border = Color(0xFF33507A), accent = Color(0xFF93B4FF), onAccent = Color(0xFF0A1E3D),
    onSurface = Color(0xFFE8EFFF), onVariant = Color(0xFFA9BEDD), dark = true
)

private val MidnightLight = paletteScheme(
    bg = Color(0xFFF2F4F8), card = Color(0xFFFFFFFF), card2 = Color(0xFFE4E7EF),
    border = Color(0xFFC6CBD8), accent = Color(0xFF2B4ACB), onAccent = Color(0xFFFFFFFF),
    onSurface = Color(0xFF111318), onVariant = Color(0xFF565E6E), dark = false
)

private val OceanLight = paletteScheme(
    bg = Color(0xFFE6F4F1), card = Color(0xFFFFFFFF), card2 = Color(0xFFD3ECE5),
    border = Color(0xFFA9CFC2), accent = Color(0xFF0F766E), onAccent = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0C2B26), onVariant = Color(0xFF47665E), dark = false
)

private val ForestLight = paletteScheme(
    bg = Color(0xFFEDF7EE), card = Color(0xFFFFFFFF), card2 = Color(0xFFD9EEDC),
    border = Color(0xFFAECFB4), accent = Color(0xFF15803D), onAccent = Color(0xFFFFFFFF),
    onSurface = Color(0xFF12261A), onVariant = Color(0xFF4A6650), dark = false
)

private val SunsetLight = paletteScheme(
    bg = Color(0xFFFDF0E9), card = Color(0xFFFFFFFF), card2 = Color(0xFFFBE3D3),
    border = Color(0xFFEBC4AC), accent = Color(0xFFC2410C), onAccent = Color(0xFFFFFFFF),
    onSurface = Color(0xFF33150A), onVariant = Color(0xFF7A5546), dark = false
)

private val CyberLight = paletteScheme(
    bg = Color(0xFFEEF0FF), card = Color(0xFFFFFFFF), card2 = Color(0xFFE0E4FF),
    border = Color(0xFFB9C0EC), accent = Color(0xFF0E7490), onAccent = Color(0xFFFFFFFF),
    onSurface = Color(0xFF141433), onVariant = Color(0xFF55557A), dark = false
)

private val SandDark = paletteScheme(
    bg = Color(0xFF211A12), card = Color(0xFF2D2417), card2 = Color(0xFF3A2E1E),
    border = Color(0xFF5A4832), accent = Color(0xFFF2B25C), onAccent = Color(0xFF2B1A05),
    onSurface = Color(0xFFF7EEDD), onVariant = Color(0xFFCBB79A), dark = true
)

private val MintDark = paletteScheme(
    bg = Color(0xFF0C1F19), card = Color(0xFF122B22), card2 = Color(0xFF18392C),
    border = Color(0xFF28543F), accent = Color(0xFF5EEAD4), onAccent = Color(0xFF04201C),
    onSurface = Color(0xFFE2F5EA), onVariant = Color(0xFFA3C4B1), dark = true
)

private val NordLight = paletteScheme(
    bg = Color(0xFFECEFF4), card = Color(0xFFFFFFFF), card2 = Color(0xFFE5E9F0),
    border = Color(0xFFC3CCD8), accent = Color(0xFF33748C), onAccent = Color(0xFFFFFFFF),
    onSurface = Color(0xFF232A35), onVariant = Color(0xFF5B6779), dark = false
)

private val AuroraLight = paletteScheme(
    bg = Color(0xFFF0EEFF), card = Color(0xFFFFFFFF), card2 = Color(0xFFE4DEFF),
    border = Color(0xFFC4B8F2), accent = Color(0xFF6D28D9), onAccent = Color(0xFFFFFFFF),
    onSurface = Color(0xFF1E1548), onVariant = Color(0xFF554E7A), dark = false
)

// Expressive shape scale: rounder than the M3 baseline but capped so
// dialogs and sheets stay grounded (extraSmall 12 / small 16 /
// medium 20 / large 24 / extraLarge 28). Pill buttons keep their own
// explicit 28dp/50dp shapes at the call sites.
private val AppShapes = Shapes(
    extraSmall = RoundedCornerShape(12.dp),
    small = RoundedCornerShape(16.dp),
    medium = RoundedCornerShape(20.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(28.dp)
)

private val SpaceGroteskFontFamily = FontFamily(
    Font(R.font.space_grotesk_bold, FontWeight.Bold),
    Font(R.font.space_grotesk_bold, FontWeight.ExtraBold),
    Font(R.font.space_grotesk_bold, FontWeight.Black)
)

private val ManropeFontFamily = FontFamily(
    Font(R.font.manrope_regular, FontWeight.Normal),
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
            fontWeight = FontWeight.Bold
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
            fontWeight = FontWeight.Normal
        ),
        bodyMedium = base.bodyMedium.copy(
            fontFamily = ManropeFontFamily,
            fontWeight = FontWeight.Normal
        ),
        bodySmall = base.bodySmall.copy(
            fontFamily = ManropeFontFamily,
            fontWeight = FontWeight.Normal
        ),
        labelLarge = base.labelLarge.copy(
            fontFamily = ManropeFontFamily,
            fontWeight = FontWeight.SemiBold
        ),
        labelMedium = base.labelMedium.copy(
            fontFamily = ManropeFontFamily,
            fontWeight = FontWeight.Medium
        ),
        labelSmall = base.labelSmall.copy(
            fontFamily = ManropeFontFamily,
            fontWeight = FontWeight.Normal
        )
    )
}

/** Returns the real brand scheme for a theme and Dark/Light style; also used
 *  by the theme picker previews so swatches always match the applied palette. */
internal fun paletteSchemeFor(mode: ThemeMode, dark: Boolean): androidx.compose.material3.ColorScheme =
    when (mode) {
        ThemeMode.CLASSIC -> if (dark) ClassicDark else ClassicLight
        ThemeMode.GLASS -> if (dark) GlassDark else GlassLight
        ThemeMode.FROST -> if (dark) FrostDark else FrostLight
        ThemeMode.MIDNIGHT -> if (dark) MidnightDark else MidnightLight
        ThemeMode.OCEAN -> if (dark) OceanDark else OceanLight
        ThemeMode.FOREST -> if (dark) ForestDark else ForestLight
        ThemeMode.SUNSET -> if (dark) SunsetDark else SunsetLight
        ThemeMode.CYBER -> if (dark) CyberDark2 else CyberLight
        ThemeMode.SAND -> if (dark) SandDark else SandLight
        ThemeMode.MINT -> if (dark) MintDark else MintLight
        ThemeMode.NORD -> if (dark) NordDark else NordLight
        ThemeMode.AURORA -> if (dark) AuroraDark else AuroraLight
    }

@Composable
fun ApkPatcherTheme(
    mode: ThemeMode = ThemeMode.CLASSIC,
    style: ThemeStyle = ThemeStyle.DARK,
    dynamicColor: Boolean = false,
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
                android.graphics.drawable.ColorDrawable(
                    android.graphics.Color.argb(
                        (scheme.background.alpha * 255f).roundToInt().coerceIn(0, 255),
                        (scheme.background.red * 255f).roundToInt().coerceIn(0, 255),
                        (scheme.background.green * 255f).roundToInt().coerceIn(0, 255),
                        (scheme.background.blue * 255f).roundToInt().coerceIn(0, 255)
                    )
                )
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

    MaterialTheme(colorScheme = scheme, shapes = AppShapes, typography = AppTypography, content = content)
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
