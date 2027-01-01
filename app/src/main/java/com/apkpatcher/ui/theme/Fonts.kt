package com.apkpatcher.ui.theme

import androidx.compose.material3.Typography
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import com.apkpatcher.R

/**
 * JetBrains Mono for code/paths/evidence. Single variable-font file
 * (wght 100-800); each entry instantiates a true weight instead of
 * reusing the bold face for SemiBold.
 */
internal val JetBrainsMonoFontFamily = FontFamily(
    Font(R.font.jetbrains_mono_variable, FontWeight.Normal),
    Font(R.font.jetbrains_mono_variable, FontWeight.Medium),
    Font(R.font.jetbrains_mono_variable, FontWeight.SemiBold),
    Font(R.font.jetbrains_mono_variable, FontWeight.Bold),
    Font(R.font.jetbrains_mono_variable, FontWeight.ExtraBold)
)


/**
 * Space Grotesk headings. Variable font (wght 300-700): Medium/Bold are
 * true instances; ExtraBold/Black clamp to the family's 700 ceiling
 * (the family ships no heavier master).
 */
internal val SpaceGroteskFontFamily = FontFamily(
    Font(R.font.space_grotesk_variable, FontWeight.Medium),
    Font(R.font.space_grotesk_variable, FontWeight.Bold),
    Font(R.font.space_grotesk_variable, FontWeight.ExtraBold),
    Font(R.font.space_grotesk_variable, FontWeight.Black)
)

/** Manrope body/labels: one variable font (wght 200-800), true weights. */
private val ManropeFontFamily = FontFamily(
    Font(R.font.manrope_variable, FontWeight.Normal),
    Font(R.font.manrope_variable, FontWeight.Medium),
    Font(R.font.manrope_variable, FontWeight.SemiBold),
    Font(R.font.manrope_variable, FontWeight.Bold),
    Font(R.font.manrope_variable, FontWeight.ExtraBold)
)

internal val AppTypography: Typography = Typography().let { base ->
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


/** Tabular numbers for counters/timers: digits keep a fixed width so
 *  ticking values do not jitter horizontally. Apply to Manrope numeric
 *  status lines; JetBrains Mono faces are already monospaced. */
internal val TnumTextStyle = TextStyle(fontFeatureSettings = "tnum")

