package com.apkpatcher.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val DarkColorScheme = darkColorScheme(
    primary = Color(0xFF00E5FF),
    secondary = Color(0xFF7C4DFF),
    tertiary = Color(0xFF03DAC6),
    background = Color(0xFF0A0E17),
    surface = Color(0xFF121621),
    onPrimary = Color.Black,
    onSurface = Color(0xFFE6F1FF)
)

@Composable
fun ApkPatcherTheme(content: @Composable () -> Unit) {
    val darkTheme = true // Forced for aesthetic
    MaterialTheme(
        colorScheme = DarkColorScheme,
        typography = Typography(),
        content = content
    )
}
