package com.apkpatcher.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat
import com.apkpatcher.R

// Semantic badge colors for finding types (theme-aware, see below).
// Each semantic color has a neon dark-theme variant (the original values)
// and a darker light-theme variant: the neon values have poor contrast on
// the light schemes' near-white surfaces.
private val AccentDark = Color(0xFF22D3EE)
private val AccentLight = Color(0xFF0E7490)
private val GoldDark = Color(0xFFFFD54F)
private val GoldLight = Color(0xFFB45309)
private val RedDark = Color(0xFFFF5C7A)
private val RedLight = Color(0xFFD32F2F)
private val GreenDark = Color(0xFF00E676)
private val GreenLight = Color(0xFF15803D)
private val BlueDark = Color(0xFF4B8BF5)
private val BlueLight = Color(0xFF1D4ED8)
private val OrangeDark = Color(0xFFFF9500)
private val OrangeLight = Color(0xFFC2410C)
private val PurpleDark = Color(0xFFA855F7)
private val PurpleLight = Color(0xFF6D28D9)
private val TealDark = Color(0xFF2DD4BF)
private val TealLight = Color(0xFF0F766E)
private val PinkDark = Color(0xFFF472B6)
private val PinkLight = Color(0xFFBE185D)
private val IndigoDark = Color(0xFF818CF8)
private val IndigoLight = Color(0xFF4F46E5)
private val LimeDark = Color(0xFFA3E635)
private val LimeLight = Color(0xFF4D7C0F)

/** True when the currently applied scheme is one of the light variants. */
@Composable
private fun isLightSemanticScheme(): Boolean =
    MaterialTheme.colorScheme.background.luminance() > 0.45f

@Composable
internal fun Accent(): Color = if (isLightSemanticScheme()) AccentLight else AccentDark

@Composable
internal fun Gold(): Color = if (isLightSemanticScheme()) GoldLight else GoldDark

@Composable
internal fun Red(): Color = if (isLightSemanticScheme()) RedLight else RedDark

@Composable
internal fun Green(): Color = if (isLightSemanticScheme()) GreenLight else GreenDark

@Composable
internal fun Blue(): Color = if (isLightSemanticScheme()) BlueLight else BlueDark

@Composable
internal fun Orange(): Color = if (isLightSemanticScheme()) OrangeLight else OrangeDark

@Composable
internal fun Purple(): Color = if (isLightSemanticScheme()) PurpleLight else PurpleDark

@Composable
internal fun Teal(): Color = if (isLightSemanticScheme()) TealLight else TealDark

@Composable
internal fun Pink(): Color = if (isLightSemanticScheme()) PinkLight else PinkDark

@Composable
internal fun Indigo(): Color = if (isLightSemanticScheme()) IndigoLight else IndigoDark

@Composable
internal fun Lime(): Color = if (isLightSemanticScheme()) LimeLight else LimeDark

enum class ThemeMode { AURORA, SAKURA, CYBER, OCEAN, VIOLET, EMBER }

fun ThemeMode.displayName(): String = when (this) {
    ThemeMode.AURORA -> "Frost"
    ThemeMode.SAKURA -> "Sakura"
    ThemeMode.CYBER -> "Cyber"
    ThemeMode.OCEAN -> "Ocean"
    ThemeMode.VIOLET -> "Violet"
    ThemeMode.EMBER -> "Ember"
}

enum class ThemeStyle { DARK, LIGHT, SYSTEM }

fun ThemeStyle.displayName(): String = when (this) {
    ThemeStyle.DARK -> "Dark"
    ThemeStyle.LIGHT -> "Light"
    ThemeStyle.SYSTEM -> "System"
}

/** Cyber Light \u2014 cyan accents on bright cool surfaces. */
private val CyberLight = lightColorScheme(
    primary = Color(0xFF0891B2),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFCFFAFE),
    onPrimaryContainer = Color(0xFF164E63),
    secondary = Color(0xFF7C3AED),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFEDE9FE),
    onSecondaryContainer = Color(0xFF4C1D95),
    tertiary = Color(0xFFB45309),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFFEF3C7),
    onTertiaryContainer = Color(0xFF78350F),
    background = Color(0xFFF1FBFD),
    onBackground = Color(0xFF0A1F26),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0A1F26),
    surfaceVariant = Color(0xFFE0F2F7),
    onSurfaceVariant = Color(0xFF4B6470),
    outline = Color(0xFFB8D4DD),
    error = Color(0xFFD32F2F),
    onError = Color(0xFFFFFFFF)
)

/** Ocean Light \u2014 teal accents on bright sea-glass surfaces. */
private val OceanLight = lightColorScheme(
    primary = Color(0xFF0F766E),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFCCFBF1),
    onPrimaryContainer = Color(0xFF134E4A),
    secondary = Color(0xFF0369A1),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFE0F2FE),
    onSecondaryContainer = Color(0xFF0C4A6E),
    tertiary = Color(0xFFB45309),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFFEF3C7),
    onTertiaryContainer = Color(0xFF78350F),
    background = Color(0xFFF0FDFA),
    onBackground = Color(0xFF0B2524),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0B2524),
    surfaceVariant = Color(0xFFDCF5F1),
    onSurfaceVariant = Color(0xFF4A6A67),
    outline = Color(0xFFB2D8D3),
    error = Color(0xFFD32F2F),
    onError = Color(0xFFFFFFFF)
)

/** Violet Light \u2014 violet accents on pale lavender surfaces. */
private val VioletLight = lightColorScheme(
    primary = Color(0xFF7C3AED),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFEDE9FE),
    onPrimaryContainer = Color(0xFF4C1D95),
    secondary = Color(0xFFDB2777),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFFCE7F3),
    onSecondaryContainer = Color(0xFF831843),
    tertiary = Color(0xFFB45309),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFFEF3C7),
    onTertiaryContainer = Color(0xFF78350F),
    background = Color(0xFFFAF7FF),
    onBackground = Color(0xFF211731),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF211731),
    surfaceVariant = Color(0xFFEFE9FA),
    onSurfaceVariant = Color(0xFF5F527A),
    outline = Color(0xFFD3C7E8),
    error = Color(0xFFD32F2F),
    onError = Color(0xFFFFFFFF)
)

/** Ember Light \u2014 orange accents on warm cream surfaces. */
private val EmberLight = lightColorScheme(
    primary = Color(0xFFEA580C),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFFFEDD5),
    onPrimaryContainer = Color(0xFF7C2D12),
    secondary = Color(0xFFC2410C),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFFFE4D6),
    onSecondaryContainer = Color(0xFF7C2D12),
    tertiary = Color(0xFFB91C1C),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFFEE2E2),
    onTertiaryContainer = Color(0xFF7F1D1D),
    background = Color(0xFFFFF8F3),
    onBackground = Color(0xFF2B1A12),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF2B1A12),
    surfaceVariant = Color(0xFFF7E8DF),
    onSurfaceVariant = Color(0xFF6E5448),
    outline = Color(0xFFDCC4B6),
    error = Color(0xFFD32F2F),
    onError = Color(0xFFFFFFFF)
)

/** Aurora Light \u2014 soft pastel light theme (the store-style design). */
private val AuroraLight = lightColorScheme(
    primary = Color(0xFF4F46E5),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE3E0FF),
    onPrimaryContainer = Color(0xFF2A2370),
    secondary = Color(0xFF0E7C86),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFD9EDEE),
    onSecondaryContainer = Color(0xFF0B3B40),
    tertiary = Color(0xFF7C4DFF),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFEDE7FF),
    onTertiaryContainer = Color(0xFF3D2A7A),
    background = Color(0xFFFAF8FF),
    onBackground = Color(0xFF1B1B2F),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF1B1B2F),
    surfaceVariant = Color(0xFFECECF4),
    onSurfaceVariant = Color(0xFF5A5A72),
    outline = Color(0xFFC9C9D9),
    error = Color(0xFFD32F2F),
    onError = Color(0xFFFFFFFF)
)

/** Sakura Light \u2014 soft rose light theme. */
private val SakuraLight = lightColorScheme(
    primary = Color(0xFFBE185D),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFFCE7F3),
    onPrimaryContainer = Color(0xFF831843),
    secondary = Color(0xFFDB2777),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFFBCFE8),
    onSecondaryContainer = Color(0xFF831843),
    tertiary = Color(0xFF9333EA),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFF3E8FF),
    onTertiaryContainer = Color(0xFF581C87),
    background = Color(0xFFFFF7FA),
    onBackground = Color(0xFF2B1820),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF2B1820),
    surfaceVariant = Color(0xFFF6E8EE),
    onSurfaceVariant = Color(0xFF6B4A58),
    outline = Color(0xFFD9BCC8),
    error = Color(0xFFD32F2F),
    onError = Color(0xFFFFFFFF)
)

/** Aurora Dark \u2014 indigo accents on deep midnight surfaces. */
private val AuroraDark = darkColorScheme(
    primary = Color(0xFF6366F1),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFF312E81),
    onPrimaryContainer = Color(0xFFE0E7FF),
    secondary = Color(0xFF22D3EE),
    onSecondary = Color(0xFF00333D),
    secondaryContainer = Color(0xFF164E63),
    onSecondaryContainer = Color(0xFFCFFAFE),
    tertiary = Color(0xFFA78BFA),
    onTertiary = Color(0xFF2E1065),
    tertiaryContainer = Color(0xFF4C1D95),
    onTertiaryContainer = Color(0xFFEDE9FE),
    background = Color(0xFF050505),
    onBackground = Color(0xFFF5F5F5),
    surface = Color(0xFF0A0A0A),
    onSurface = Color(0xFFF5F5F5),
    surfaceVariant = Color(0xFF111111),
    onSurfaceVariant = Color(0xFF9BA0A6),
    outline = Color(0xFF262626),
    surfaceDim = Color(0xFF050505),
    surfaceBright = Color(0xFF111111),
    surfaceContainerLowest = Color(0xFF050505),
    surfaceContainerLow = Color(0xFF0A0A0A),
    surfaceContainer = Color(0xFF0D0D0D),
    surfaceContainerHigh = Color(0xFF111111),
    surfaceContainerHighest = Color(0xFF161616),
    scrim = Color(0xFF000000),
    inverseSurface = Color(0xFFF5F5F5),
    inverseOnSurface = Color(0xFF050505),
    inversePrimary = Color(0xFF6366F1),
    error = Color(0xFFFB7185),
    onError = Color(0xFF3D0A16)
)

/** Sakura Dark \u2014 rose accents on deep plum surfaces. */
private val SakuraDark = darkColorScheme(
    primary = Color(0xFFEC4899),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFF831843),
    onPrimaryContainer = Color(0xFFFCE7F3),
    secondary = Color(0xFFF472B6),
    onSecondary = Color(0xFF4C0519),
    secondaryContainer = Color(0xFF881337),
    onSecondaryContainer = Color(0xFFFFE4E6),
    tertiary = Color(0xFFC084FC),
    onTertiary = Color(0xFF3B0764),
    tertiaryContainer = Color(0xFF581C87),
    onTertiaryContainer = Color(0xFFF3E8FF),
    background = Color(0xFF050505),
    onBackground = Color(0xFFF5F5F5),
    surface = Color(0xFF0A0A0A),
    onSurface = Color(0xFFF5F5F5),
    surfaceVariant = Color(0xFF111111),
    onSurfaceVariant = Color(0xFF9BA0A6),
    outline = Color(0xFF262626),
    surfaceDim = Color(0xFF050505),
    surfaceBright = Color(0xFF111111),
    surfaceContainerLowest = Color(0xFF050505),
    surfaceContainerLow = Color(0xFF0A0A0A),
    surfaceContainer = Color(0xFF0D0D0D),
    surfaceContainerHigh = Color(0xFF111111),
    surfaceContainerHighest = Color(0xFF161616),
    scrim = Color(0xFF000000),
    inverseSurface = Color(0xFFF5F5F5),
    inverseOnSurface = Color(0xFF050505),
    inversePrimary = Color(0xFFEC4899),
    error = Color(0xFFFB7185),
    onError = Color(0xFF3D0A16)
)

/** Cyber Dark \u2014 the original dark cyan theme. */
private val CyberDark = darkColorScheme(
    primary = Color(0xFFA855F7),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFF2A1540),
    onPrimaryContainer = Color(0xFFD8B4FE),
    secondary = Color(0xFF22D3EE),
    onSecondary = Color(0xFF00333D),
    secondaryContainer = Color(0xFF0A2E3A),
    onSecondaryContainer = Color(0xFFA5F3FC),
    tertiary = Color(0xFF00E676),
    onTertiary = Color(0xFF00331A),
    tertiaryContainer = Color(0xFF06301C),
    onTertiaryContainer = Color(0xFFA7F3D0),
    background = Color(0xFF050505),
    onBackground = Color(0xFFF5F5F5),
    surface = Color(0xFF0A0A0A),
    onSurface = Color(0xFFF5F5F5),
    surfaceVariant = Color(0xFF111111),
    onSurfaceVariant = Color(0xFF9BA0A6),
    outline = Color(0xFF262626),
    surfaceDim = Color(0xFF050505),
    surfaceBright = Color(0xFF111111),
    surfaceContainerLowest = Color(0xFF050505),
    surfaceContainerLow = Color(0xFF0A0A0A),
    surfaceContainer = Color(0xFF0D0D0D),
    surfaceContainerHigh = Color(0xFF111111),
    surfaceContainerHighest = Color(0xFF161616),
    scrim = Color(0xFF000000),
    inverseSurface = Color(0xFFF5F5F5),
    inverseOnSurface = Color(0xFF050505),
    inversePrimary = Color(0xFFA855F7),
    error = Color(0xFFFF5370),
    onError = Color(0xFF2A0008)
)

/** Ocean Dark \u2014 deep-sea teal dark theme. */
private val OceanDark = darkColorScheme(
    primary = Color(0xFF2DD4BF),
    onPrimary = Color(0xFF04211D),
    primaryContainer = Color(0xFF0B3B36),
    onPrimaryContainer = Color(0xFF99F6E4),
    secondary = Color(0xFF38BDF8),
    onSecondary = Color(0xFF082F49),
    secondaryContainer = Color(0xFF0C2D44),
    onSecondaryContainer = Color(0xFFBAE6FD),
    tertiary = Color(0xFFFBBF24),
    onTertiary = Color(0xFF3A2503),
    tertiaryContainer = Color(0xFF3A2A08),
    onTertiaryContainer = Color(0xFFFDE68A),
    background = Color(0xFF050505),
    onBackground = Color(0xFFF5F5F5),
    surface = Color(0xFF0A0A0A),
    onSurface = Color(0xFFF5F5F5),
    surfaceVariant = Color(0xFF111111),
    onSurfaceVariant = Color(0xFF9BA0A6),
    outline = Color(0xFF262626),
    surfaceDim = Color(0xFF050505),
    surfaceBright = Color(0xFF111111),
    surfaceContainerLowest = Color(0xFF050505),
    surfaceContainerLow = Color(0xFF0A0A0A),
    surfaceContainer = Color(0xFF0D0D0D),
    surfaceContainerHigh = Color(0xFF111111),
    surfaceContainerHighest = Color(0xFF161616),
    scrim = Color(0xFF000000),
    inverseSurface = Color(0xFFF5F5F5),
    inverseOnSurface = Color(0xFF050505),
    inversePrimary = Color(0xFF2DD4BF),
    error = Color(0xFFFB7185),
    onError = Color(0xFF3D0A16)
)

/** Violet Dark \u2014 deep purple dark theme. */
private val VioletDark = darkColorScheme(
    primary = Color(0xFFA855F7),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFF3B1D5A),
    onPrimaryContainer = Color(0xFFF3E8FF),
    secondary = Color(0xFFF472B6),
    onSecondary = Color(0xFF3B0A2A),
    secondaryContainer = Color(0xFF3B1330),
    onSecondaryContainer = Color(0xFFFCE7F3),
    tertiary = Color(0xFFFBBF24),
    onTertiary = Color(0xFF3A2503),
    tertiaryContainer = Color(0xFF3A2A08),
    onTertiaryContainer = Color(0xFFFDE68A),
    background = Color(0xFF050505),
    onBackground = Color(0xFFF5F5F5),
    surface = Color(0xFF0A0A0A),
    onSurface = Color(0xFFF5F5F5),
    surfaceVariant = Color(0xFF111111),
    onSurfaceVariant = Color(0xFF9BA0A6),
    outline = Color(0xFF262626),
    surfaceDim = Color(0xFF050505),
    surfaceBright = Color(0xFF111111),
    surfaceContainerLowest = Color(0xFF050505),
    surfaceContainerLow = Color(0xFF0A0A0A),
    surfaceContainer = Color(0xFF0D0D0D),
    surfaceContainerHigh = Color(0xFF111111),
    surfaceContainerHighest = Color(0xFF161616),
    scrim = Color(0xFF000000),
    inverseSurface = Color(0xFFF5F5F5),
    inverseOnSurface = Color(0xFF050505),
    inversePrimary = Color(0xFFA855F7),
    error = Color(0xFFFB7185),
    onError = Color(0xFF3D0A16)
)

/** Ember Dark \u2014 warm charcoal and orange dark theme. */
private val EmberDark = darkColorScheme(
    primary = Color(0xFFFF8A4C),
    onPrimary = Color(0xFF2D1200),
    primaryContainer = Color(0xFF4A2410),
    onPrimaryContainer = Color(0xFFFFE1D0),
    secondary = Color(0xFFFFB86B),
    onSecondary = Color(0xFF2E1A00),
    secondaryContainer = Color(0xFF3B2A10),
    onSecondaryContainer = Color(0xFFFFE7C2),
    tertiary = Color(0xFFFF6B6B),
    onTertiary = Color(0xFF3A0A0A),
    tertiaryContainer = Color(0xFF4A1C1C),
    onTertiaryContainer = Color(0xFFFFDAD6),
    background = Color(0xFF050505),
    onBackground = Color(0xFFF5F5F5),
    surface = Color(0xFF0A0A0A),
    onSurface = Color(0xFFF5F5F5),
    surfaceVariant = Color(0xFF111111),
    onSurfaceVariant = Color(0xFF9BA0A6),
    outline = Color(0xFF262626),
    surfaceDim = Color(0xFF050505),
    surfaceBright = Color(0xFF111111),
    surfaceContainerLowest = Color(0xFF050505),
    surfaceContainerLow = Color(0xFF0A0A0A),
    surfaceContainer = Color(0xFF0D0D0D),
    surfaceContainerHigh = Color(0xFF111111),
    surfaceContainerHighest = Color(0xFF161616),
    scrim = Color(0xFF000000),
    inverseSurface = Color(0xFFF5F5F5),
    inverseOnSurface = Color(0xFF050505),
    inversePrimary = Color(0xFFFF8A4C),
    error = Color(0xFFFF6B81),
    onError = Color(0xFF3D0A12)
)

private val AppShapes = Shapes(
    extraSmall = RoundedCornerShape(4.dp),
    small = RoundedCornerShape(6.dp),
    medium = RoundedCornerShape(8.dp),
    large = RoundedCornerShape(10.dp),
    extraLarge = RoundedCornerShape(12.dp)
)

private val SoraFontFamily = FontFamily(
    Font(R.font.sora_regular, FontWeight.Normal),
    Font(R.font.sora_semibold, FontWeight.SemiBold),
    Font(R.font.sora_bold, FontWeight.Bold),
    Font(R.font.sora_extrabold, FontWeight.ExtraBold)
)

private val AppTypography: Typography = Typography().let { base ->
    Typography(
        displayLarge = base.displayLarge.copy(fontFamily = SoraFontFamily),
        displayMedium = base.displayMedium.copy(fontFamily = SoraFontFamily),
        displaySmall = base.displaySmall.copy(fontFamily = SoraFontFamily),
        headlineLarge = base.headlineLarge.copy(fontFamily = SoraFontFamily),
        headlineMedium = base.headlineMedium.copy(fontFamily = SoraFontFamily),
        headlineSmall = base.headlineSmall.copy(fontFamily = SoraFontFamily),
        titleLarge = base.titleLarge.copy(fontFamily = SoraFontFamily),
        titleMedium = base.titleMedium.copy(fontFamily = SoraFontFamily),
        titleSmall = base.titleSmall.copy(fontFamily = SoraFontFamily),
        // Body and labels are monospace, UnoRouter-style; headings stay
        // geometric sans (Sora) like the reference screenshots.
        bodyLarge = base.bodyLarge.copy(fontFamily = FontFamily.Monospace),
        bodyMedium = base.bodyMedium.copy(fontFamily = FontFamily.Monospace),
        bodySmall = base.bodySmall.copy(fontFamily = FontFamily.Monospace),
        labelLarge = base.labelLarge.copy(fontFamily = FontFamily.Monospace),
        labelMedium = base.labelMedium.copy(fontFamily = FontFamily.Monospace),
        labelSmall = base.labelSmall.copy(fontFamily = FontFamily.Monospace)
    )
}

@Composable
fun ApkPatcherTheme(
    mode: ThemeMode = ThemeMode.CYBER,
    style: ThemeStyle = ThemeStyle.DARK,
    content: @Composable () -> Unit
) {
    val resolvedStyle = if (style == ThemeStyle.SYSTEM) {
        if (isSystemInDarkTheme()) ThemeStyle.DARK else ThemeStyle.LIGHT
    } else {
        style
    }
    val scheme = when (mode) {
        ThemeMode.AURORA -> if (resolvedStyle == ThemeStyle.DARK) AuroraDark else AuroraLight
        ThemeMode.SAKURA -> if (resolvedStyle == ThemeStyle.DARK) SakuraDark else SakuraLight
        ThemeMode.CYBER -> if (resolvedStyle == ThemeStyle.DARK) CyberDark else CyberLight
        ThemeMode.OCEAN -> if (resolvedStyle == ThemeStyle.DARK) OceanDark else OceanLight
        ThemeMode.VIOLET -> if (resolvedStyle == ThemeStyle.DARK) VioletDark else VioletLight
        ThemeMode.EMBER -> if (resolvedStyle == ThemeStyle.DARK) EmberDark else EmberLight
    }
    val view = LocalView.current
    val activity = view.context as? android.app.Activity

    SideEffect {
        activity?.window?.apply {
            WindowCompat.setDecorFitsSystemWindows(this, false)
            statusBarColor = Color.Transparent.toArgb()
            navigationBarColor = scheme.background.toArgb()
            val controller = WindowCompat.getInsetsController(this, view)
            val lightBars = resolvedStyle == ThemeStyle.LIGHT
            controller.isAppearanceLightStatusBars = lightBars
            controller.isAppearanceLightNavigationBars = lightBars
        }
    }

    MaterialTheme(colorScheme = scheme, shapes = AppShapes, typography = AppTypography, content = content)
}
