package com.apkpatcher.ui

import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.interaction.InteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback

/**
 * One consistent vocabulary of haptic moments across the app, so taps
 * feel the same everywhere instead of only the bottom nav buzzing:
 *  - [SELECT] tab/segment/theme/card selection and finding toggles;
 *  - [CONFIRM] starting a scan, confirming a patch, successful export;
 *  - [DESTRUCTIVE] delete/clear/forget actions;
 *  - [ERROR] a failed patch or export.
 */
enum class AppHaptic { SELECT, CONFIRM, DESTRUCTIVE, ERROR }

/**
 * Returns a stable `(AppHaptic) -> Unit` performer, or a no-op when
 * [enabled] is false (the Settings haptics toggle).
 */
@Composable
fun rememberAppHaptics(enabled: Boolean = true): (AppHaptic) -> Unit {
    val haptics = LocalHapticFeedback.current
    return remember(enabled, haptics) {
        { kind: AppHaptic ->
            if (enabled) {
                haptics.performHapticFeedback(
                    when (kind) {
                        AppHaptic.SELECT -> HapticFeedbackType.TextHandleMove
                        AppHaptic.CONFIRM -> HapticFeedbackType.GestureThresholdActivate
                        AppHaptic.DESTRUCTIVE, AppHaptic.ERROR ->
                            HapticFeedbackType.LongPress
                    }
                )
            }
        }
    }
}

/**
 * Expressive press state: the component scales down slightly while
 * pressed and springs back on release. Use on custom clickables that
 * suppress the ripple indication (bottom nav) so a tap still has a
 * visible, tactile response. Material buttons keep their own ripple.
 */
@Composable
fun Modifier.expressivePress(
    interactionSource: InteractionSource,
    pressedScale: Float = 0.96f
): Modifier {
    val pressed by interactionSource.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed) pressedScale else 1f,
        animationSpec = spring(
            dampingRatio = Spring.DampingRatioMediumBouncy,
            stiffness = Spring.StiffnessMediumLow
        ),
        label = "expressivePress"
    )
    return graphicsLayer {
        scaleX = scale
        scaleY = scale
    }
}
