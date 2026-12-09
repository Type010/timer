package com.stellar.app.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalContext

private val DarkScheme = darkColorScheme(
    primary = StellarBlueLight,
    onPrimary = androidx.compose.ui.graphics.Color(0xFF00315F),
    primaryContainer = androidx.compose.ui.graphics.Color(0xFF234A7D),
    onPrimaryContainer = androidx.compose.ui.graphics.Color(0xFFD6E3FF),
    secondary = androidx.compose.ui.graphics.Color(0xFFBFC6DC),
    onSecondary = androidx.compose.ui.graphics.Color(0xFF293042),
    secondaryContainer = androidx.compose.ui.graphics.Color(0xFF3F4759),
    onSecondaryContainer = androidx.compose.ui.graphics.Color(0xFFDBE2F9),
    tertiary = StellarCyan,
    onTertiary = androidx.compose.ui.graphics.Color(0xFF00363F),
    tertiaryContainer = androidx.compose.ui.graphics.Color(0xFF004F5A),
    onTertiaryContainer = androidx.compose.ui.graphics.Color(0xFFB4EBFF),
    error = androidx.compose.ui.graphics.Color(0xFFFFB4AB),
    onError = androidx.compose.ui.graphics.Color(0xFF690005),
    errorContainer = androidx.compose.ui.graphics.Color(0xFF93000A),
    onErrorContainer = androidx.compose.ui.graphics.Color(0xFFFFDAD6),
    background = StellarInk,
    onBackground = StellarText,
    surface = StellarInk,
    onSurface = StellarText,
    surfaceVariant = StellarSurfaceHigh,
    onSurfaceVariant = StellarMuted,
    outline = androidx.compose.ui.graphics.Color(0xFF444B5C),
    outlineVariant = androidx.compose.ui.graphics.Color(0xFF2C3344),
    surfaceContainerLowest = androidx.compose.ui.graphics.Color(0xFF090B0F),
    surfaceContainerLow = androidx.compose.ui.graphics.Color(0xFF12151B),
    surfaceContainer = StellarSurface,
    surfaceContainerHigh = StellarSurfaceHigh,
    surfaceContainerHighest = androidx.compose.ui.graphics.Color(0xFF262C3A),
)

private val LightScheme = lightColorScheme(
    primary = androidx.compose.ui.graphics.Color(0xFF2B5EA7),
    onPrimary = androidx.compose.ui.graphics.Color(0xFFFFFFFF),
    primaryContainer = androidx.compose.ui.graphics.Color(0xFFD6E3FF),
    onPrimaryContainer = androidx.compose.ui.graphics.Color(0xFF001B3E),
    secondary = androidx.compose.ui.graphics.Color(0xFF565E71),
    onSecondary = androidx.compose.ui.graphics.Color(0xFFFFFFFF),
    secondaryContainer = androidx.compose.ui.graphics.Color(0xFFDBE2F9),
    onSecondaryContainer = androidx.compose.ui.graphics.Color(0xFF131C2B),
    tertiary = androidx.compose.ui.graphics.Color(0xFF00677A),
    onTertiary = androidx.compose.ui.graphics.Color(0xFFFFFFFF),
    tertiaryContainer = androidx.compose.ui.graphics.Color(0xFFB4EBFF),
    onTertiaryContainer = androidx.compose.ui.graphics.Color(0xFF001F27),
    error = androidx.compose.ui.graphics.Color(0xFFBA1A1A),
    onError = androidx.compose.ui.graphics.Color(0xFFFFFFFF),
    errorContainer = androidx.compose.ui.graphics.Color(0xFFFFDAD6),
    onErrorContainer = androidx.compose.ui.graphics.Color(0xFF410002),
    background = androidx.compose.ui.graphics.Color(0xFFF7F8FC),
    onBackground = androidx.compose.ui.graphics.Color(0xFF191C20),
    surface = androidx.compose.ui.graphics.Color(0xFFF7F8FC),
    onSurface = androidx.compose.ui.graphics.Color(0xFF191C20),
    surfaceVariant = androidx.compose.ui.graphics.Color(0xFFE0E2EC),
    onSurfaceVariant = androidx.compose.ui.graphics.Color(0xFF44474F),
    outline = androidx.compose.ui.graphics.Color(0xFF74777F),
    outlineVariant = androidx.compose.ui.graphics.Color(0xFFC4C6D0),
)

@Composable
fun StellarTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = true,
    content: @Composable () -> Unit,
) {
    val context = LocalContext.current
    val colors = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S ->
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        darkTheme -> DarkScheme
        else -> LightScheme
    }
    MaterialTheme(
        colorScheme = colors,
        typography = StellarTypography,
        shapes = StellarShapes,
        content = content,
    )
}
