package com.apkpatcher.ui

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat
import com.apkpatcher.R

// Semantic badge colors for finding types \u2014 constant across themes.
internal val Accent = Color(0xFF00E5FF)
internal val Gold = Color(0xFFFFD54F)
internal val Red = Color(0xFFFF5370)
internal val Green = Color(0xFF00E676)
internal val Blue = Color(0xFF448AFF)
internal val Orange = Color(0xFFFF9100)
internal val Purple = Color(0xFF7C4DFF)
internal val Teal = Color(0xFF26A69A)
internal val Pink = Color(0xFFFF4081)
internal val Indigo = Color(0xFF7986CB)
internal val Lime = Color(0xFFCDDC39)

enum class ThemeMode { AURORA, SAKURA, CYBER, OCEAN, VIOLET, EMBER }

fun ThemeMode.displayName(): String = when (this) {
    ThemeMode.AURORA -> "Frost"
    ThemeMode.SAKURA -> "Sakura"
    ThemeMode.CYBER -> "Cyber"
    ThemeMode.OCEAN -> "Ocean"
    ThemeMode.VIOLET -> "Violet"
    ThemeMode.EMBER -> "Ember"
}

fun ThemeMode.isLight(): Boolean = this == ThemeMode.AURORA || this == ThemeMode.SAKURA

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

/** Cyber Dark \u2014 the original dark cyan theme. */
private val CyberDark = darkColorScheme(
    primary = Color(0xFF00E5FF),
    onPrimary = Color(0xFF00141A),
    primaryContainer = Color(0xFF064E5E),
    onPrimaryContainer = Color(0xFFCFFAFE),
    secondary = Color(0xFF7C4DFF),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFF12312E),
    onSecondaryContainer = Color(0xFFB9F5EA),
    tertiary = Color(0xFFFFD54F),
    onTertiary = Color(0xFF1A1400),
    tertiaryContainer = Color(0xFF3A2E0D),
    onTertiaryContainer = Color(0xFFFFE9A8),
    background = Color(0xFF060A12),
    onBackground = Color(0xFFE6EEF8),
    surface = Color(0xFF0E1524),
    onSurface = Color(0xFFE6EEF8),
    surfaceVariant = Color(0xFF131C2E),
    onSurfaceVariant = Color(0xFF8FA3BF),
    outline = Color(0xFF2A3A52),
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
    background = Color(0xFF06121C),
    onBackground = Color(0xFFE6F1F5),
    surface = Color(0xFF0B1E2E),
    onSurface = Color(0xFFE6F1F5),
    surfaceVariant = Color(0xFF12293D),
    onSurfaceVariant = Color(0xFF8FB3C7),
    outline = Color(0xFF21435C),
    error = Color(0xFFFB7185),
    onError = Color(0xFF3D0A16)
)

/** Violet Dark \u2014 deep purple dark theme. */
private val VioletDark = darkColorScheme(
    primary = Color(0xFFC084FC),
    onPrimary = Color(0xFF2A0B45),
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
    background = Color(0xFF0B0714),
    onBackground = Color(0xFFF3EEFF),
    surface = Color(0xFF151027),
    onSurface = Color(0xFFF3EEFF),
    surfaceVariant = Color(0xFF211A38),
    onSurfaceVariant = Color(0xFFB8AED4),
    outline = Color(0xFF3D3260),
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
    background = Color(0xFF110A08),
    onBackground = Color(0xFFF7ECE6),
    surface = Color(0xFF1B1210),
    onSurface = Color(0xFFF7ECE6),
    surfaceVariant = Color(0xFF2A1D19),
    onSurfaceVariant = Color(0xFFC7B3AA),
    outline = Color(0xFF4C3A33),
    error = Color(0xFFFF6B81),
    onError = Color(0xFF3D0A12)
)

private val AppShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(18.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(28.dp)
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
        bodyLarge = base.bodyLarge.copy(fontFamily = SoraFontFamily),
        bodyMedium = base.bodyMedium.copy(fontFamily = SoraFontFamily),
        bodySmall = base.bodySmall.copy(fontFamily = SoraFontFamily),
        labelLarge = base.labelLarge.copy(fontFamily = SoraFontFamily),
        labelMedium = base.labelMedium.copy(fontFamily = SoraFontFamily),
        labelSmall = base.labelSmall.copy(fontFamily = SoraFontFamily)
    )
}

@Composable
fun ApkPatcherTheme(mode: ThemeMode = ThemeMode.CYBER, content: @Composable () -> Unit) {
    val scheme = when (mode) {
        ThemeMode.AURORA -> AuroraLight
        ThemeMode.SAKURA -> SakuraLight
        ThemeMode.CYBER -> CyberDark
        ThemeMode.OCEAN -> OceanDark
        ThemeMode.VIOLET -> VioletDark
        ThemeMode.EMBER -> EmberDark
    }
    val view = LocalView.current
    val activity = view.context as? android.app.Activity

    SideEffect {
        activity?.window?.apply {
            WindowCompat.setDecorFitsSystemWindows(this, false)
            statusBarColor = Color.Transparent.toArgb()
            navigationBarColor = scheme.background.toArgb()
            val controller = WindowCompat.getInsetsController(this, view)
            val lightBars = mode.isLight()
            controller.isAppearanceLightStatusBars = lightBars
            controller.isAppearanceLightNavigationBars = lightBars
        }
    }

    MaterialTheme(colorScheme = scheme, shapes = AppShapes, typography = AppTypography, content = content)
}
