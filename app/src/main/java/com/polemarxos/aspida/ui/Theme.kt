package com.polemarxos.aspida.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

/** Bronze of the shield and the deep blue of its field. */
val Bronze = Color(0xFFE0A84A)
val BronzeDark = Color(0xFF9A6A1F)
val Danger = Color(0xFFE5574F)
val Safe = Color(0xFF4CC38A)

private val dark = darkColorScheme(
    primary = Bronze,
    onPrimary = Color(0xFF2A1A00),
    primaryContainer = Color(0xFF4A3510),
    onPrimaryContainer = Color(0xFFFFDEA6),
    secondary = Color(0xFF8DB8E8),
    secondaryContainer = Color(0xFF1E3A5C),
    onSecondaryContainer = Color(0xFFD3E4FF),
    tertiary = Safe,
    error = Danger,
    background = Color(0xFF0E1622),
    surface = Color(0xFF0E1622),
    surfaceContainerLowest = Color(0xFF0A111B),
    surfaceContainerLow = Color(0xFF121C2A),
    surfaceContainer = Color(0xFF162232),
    surfaceContainerHigh = Color(0xFF1C2A3D),
    surfaceContainerHighest = Color(0xFF233349),
    onSurface = Color(0xFFE6EAF0),
    onSurfaceVariant = Color(0xFFAEB8C6),
    outline = Color(0xFF5B6B80),
    outlineVariant = Color(0xFF2E3D52),
)

private val light = lightColorScheme(
    primary = BronzeDark,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFFFE2B0),
    onPrimaryContainer = Color(0xFF2A1A00),
    secondary = Color(0xFF1F5A93),
    secondaryContainer = Color(0xFFD5E5FA),
    onSecondaryContainer = Color(0xFF0B2A4A),
    tertiary = Color(0xFF1E8A57),
    error = Color(0xFFC62828),
    background = Color(0xFFF7F8FB),
    surface = Color(0xFFF7F8FB),
)

/** [mode]: "system", "light" or "dark". */
@Composable
fun AspidaTheme(mode: String, content: @Composable () -> Unit) {
    val isDark = when (mode) {
        "light" -> false
        "dark" -> true
        else -> isSystemInDarkTheme()
    }
    MaterialTheme(colorScheme = if (isDark) dark else light, content = content)
}
