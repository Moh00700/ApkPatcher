package com.apkpatcher.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import android.provider.Settings
import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.spring
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Density
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toDrawable
import androidx.core.content.edit
import androidx.core.view.WindowCompat
import com.apkpatcher.R
import com.apkpatcher.ui.theme.AppTypography
import com.apkpatcher.ui.theme.paletteSchemeFor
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

/**
 * Canonical dark-mode flag for the applied theme, provided by
 * [ApkPatcherTheme] from the resolved Dark/Light style (or the authored
 * palette's `dark` flag). Call sites must not re-derive "is this scheme
 * light" from background luminance thresholds — those drifted (0.45 /
 * 0.4 / 0.35 in different places). The luminance fallback only applies
 * outside the theme provider (previews/tests).
 */
internal val LocalIsDarkTheme = staticCompositionLocalOf<Boolean?> { null }

/** True when the applied theme is a dark variant. */
@Composable
internal fun isDarkTheme(): Boolean =
    LocalIsDarkTheme.current
        ?: (MaterialTheme.colorScheme.background.luminance() <= 0.45f)

/** True when the currently applied scheme is one of the light variants. */
@Composable
private fun isLightSemanticScheme(): Boolean = !isDarkTheme()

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

enum class ThemeMode(@param:StringRes val labelRes: Int) {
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
    AURORA(R.string.theme_aurora),
    INK(R.string.theme_ink),
    DRACULA(R.string.theme_dracula)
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
    ThemeMode.INK -> "Ink"
    ThemeMode.DRACULA -> "Dracula"
}

enum class ThemeStyle(@param:StringRes val labelRes: Int) {
    DARK(R.string.theme_style_dark),
    LIGHT(R.string.theme_style_light),
    SYSTEM(R.string.theme_style_system)
}

fun ThemeStyle.displayName(): String = when (this) {
    ThemeStyle.DARK -> "Dark"
    ThemeStyle.LIGHT -> "Light"
    ThemeStyle.SYSTEM -> "System"
}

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

/**
 * Granular corner-radius tiers for hand-rolled shapes (Material3's
 * [Shapes] only has five slots). Prefer these tokens over ad-hoc dp
 * literals at call sites; AppShapes above is built from the same ladder.
 */
internal object AppRadii {
    val Xs = 4.dp
    val Control = 10.dp
    val Field = 14.dp
    val Medium = 20.dp
    val Card = 24.dp
    val Dialog = 28.dp
    val Pill = 50.dp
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
        // Persist the window background synchronously so the next launch
        // can paint the identical first frame before setContent (zero
        // flash); colors.xml remains the documented first-run fallback.
        try {
            val argb = android.graphics.Color.argb(
                (scheme.background.alpha * 255f).roundToInt().coerceIn(0, 255),
                (scheme.background.red * 255f).roundToInt().coerceIn(0, 255),
                (scheme.background.green * 255f).roundToInt().coerceIn(0, 255),
                (scheme.background.blue * 255f).roundToInt().coerceIn(0, 255)
            )
            context.getSharedPreferences("theme_window", android.content.Context.MODE_PRIVATE)
                .edit {
                    putInt("window_bg_color", argb)
                }
        } catch (_: Throwable) {
        }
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
            val lightBars = !dark
            controller.isAppearanceLightStatusBars = lightBars
            controller.isAppearanceLightNavigationBars = lightBars
        }
    }

    val baseDensity = LocalDensity.current
    val fontScale = (textSizePercent.coerceIn(80, 130) / 100f).let {
        baseDensity.fontScale * it
    }
    CompositionLocalProvider(
        LocalIsDarkTheme provides dark,
        LocalDensity provides Density(baseDensity.density, fontScale)
    ) {
        MaterialTheme(colorScheme = scheme, shapes = AppShapes, typography = AppTypography, content = content)
    }
}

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

/** Named expressive spring presets (M3-style tiers over [rememberPresetSpring]). */
@Composable
internal fun <T> rememberAppSpringSnappy(): FiniteAnimationSpec<T> =
    rememberPresetSpring(dampingRatio = 0.75f, stiffness = 800f)

@Composable
internal fun <T> rememberAppSpringBouncy(): FiniteAnimationSpec<T> =
    rememberPresetSpring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMediumLow)

@Composable
internal fun <T> rememberAppSpringGentle(): FiniteAnimationSpec<T> =
    rememberPresetSpring(dampingRatio = Spring.DampingRatioNoBouncy, stiffness = Spring.StiffnessLow)

@Composable
private fun <T> rememberPresetSpring(
    dampingRatio: Float,
    stiffness: Float
): FiniteAnimationSpec<T> {
    val motionEnabled = rememberMotionEnabled()
    return remember(motionEnabled, dampingRatio, stiffness) {
        if (motionEnabled) {
            spring(dampingRatio = dampingRatio, stiffness = stiffness)
        } else {
            spring(dampingRatio = 1f, stiffness = Spring.StiffnessHigh * 4f)
        }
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
