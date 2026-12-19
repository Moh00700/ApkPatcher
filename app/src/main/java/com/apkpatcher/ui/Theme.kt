package com.apkpatcher.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat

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
internal val Bg = Color(0xFF060A12)
internal val Surface = Color(0xFF0E1524)
internal val SurfaceAlt = Color(0xFF131C2E)
internal val TextMain = Color(0xFFE6EEF8)
internal val TextMuted = Color(0xFF8FA3BF)

private val DarkScheme = darkColorScheme(
    primary = Color(0xFF00E5FF),
    onPrimary = Color(0xFF00141A),
    secondary = Color(0xFF7C4DFF),
    onSecondary = Color(0xFFFFFFFF),
    tertiary = Color(0xFFFFD54F),
    onTertiary = Color(0xFF1A1400),
    background = Color(0xFF060A12),
    onBackground = Color(0xFFE6EEF8),
    surface = Color(0xFF0E1524),
    onSurface = Color(0xFFE6EEF8),
    surfaceVariant = Color(0xFF131C2E),
    onSurfaceVariant = Color(0xFF8FA3BF),
    error = Color(0xFFFF5370)
)

@Composable
fun ApkPatcherTheme(content: @Composable () -> Unit) {
    val view = LocalView.current
    val activity = view.context as? android.app.Activity

    SideEffect {
        activity?.window?.apply {
            WindowCompat.setDecorFitsSystemWindows(this, false)
            statusBarColor = Color.Transparent.toArgb()
            navigationBarColor = Color(0xFF060A12).toArgb()
        }
    }

    MaterialTheme(colorScheme = DarkScheme, content = content)
}
