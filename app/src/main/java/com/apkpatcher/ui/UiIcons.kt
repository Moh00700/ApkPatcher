package com.apkpatcher.ui

import android.provider.Settings
import androidx.compose.animation.core.AnimationSpec
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import java.util.Random
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

/**
 * Small hand-drawn stroke icons (no icon-font dependency). Coordinates are
 * fractions of the canvas size so they scale cleanly.
 */

private fun DrawScope.stroke(widthFraction: Float = 0.09f): Stroke =
    Stroke(
        width = size.minDimension * widthFraction,
        cap = StrokeCap.Round,
        join = StrokeJoin.Round
    )

private fun DrawScope.fx(fraction: Float) = size.width * fraction
private fun DrawScope.fy(fraction: Float) = size.height * fraction

@Composable
fun SortIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        val line = Path().apply {
            moveTo(fx(0.32f), fy(0.84f))
            lineTo(fx(0.32f), fy(0.24f))
            moveTo(fx(0.15f), fy(0.40f))
            lineTo(fx(0.32f), fy(0.21f))
            lineTo(fx(0.49f), fy(0.40f))
        }
        drawPath(line, color, style = stroke())
        val down = Path().apply {
            moveTo(fx(0.68f), fy(0.16f))
            lineTo(fx(0.68f), fy(0.76f))
            moveTo(fx(0.51f), fy(0.60f))
            lineTo(fx(0.68f), fy(0.79f))
            lineTo(fx(0.85f), fy(0.60f))
        }
        drawPath(down, color, style = stroke())
    }
}

@Composable
fun HeartIcon(color: Color, modifier: Modifier = Modifier, filled: Boolean = false) {
    Canvas(modifier.size(22.dp)) {
        val heart = Path().apply {
            moveTo(fx(0.50f), fy(0.88f))
            cubicTo(fx(0.10f), fy(0.62f), fx(0.04f), fy(0.44f), fx(0.04f), fy(0.31f))
            cubicTo(fx(0.04f), fy(0.17f), fx(0.15f), fy(0.07f), fx(0.28f), fy(0.07f))
            cubicTo(fx(0.39f), fy(0.07f), fx(0.47f), fy(0.13f), fx(0.50f), fy(0.21f))
            cubicTo(fx(0.53f), fy(0.13f), fx(0.61f), fy(0.07f), fx(0.72f), fy(0.07f))
            cubicTo(fx(0.85f), fy(0.07f), fx(0.96f), fy(0.17f), fx(0.96f), fy(0.31f))
            cubicTo(fx(0.96f), fy(0.44f), fx(0.90f), fy(0.62f), fx(0.50f), fy(0.88f))
            close()
        }
        if (filled) {
            drawPath(heart, color)
        } else {
            drawPath(heart, color, style = stroke())
        }
    }
}

@Composable
fun HomeIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        val path = Path().apply {
            moveTo(fx(0.16f), fy(0.46f))
            lineTo(fx(0.50f), fy(0.15f))
            lineTo(fx(0.84f), fy(0.46f))
            moveTo(fx(0.27f), fy(0.38f))
            lineTo(fx(0.27f), fy(0.85f))
            lineTo(fx(0.73f), fy(0.85f))
            lineTo(fx(0.73f), fy(0.38f))
            moveTo(fx(0.43f), fy(0.85f))
            lineTo(fx(0.43f), fy(0.62f))
            lineTo(fx(0.57f), fy(0.62f))
            lineTo(fx(0.57f), fy(0.85f))
        }
        drawPath(path, color, style = stroke())
    }
}

@Composable
fun GearIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        val cx = fx(0.50f)
        val cy = fy(0.50f)
        val rOut = size.minDimension * 0.40f
        val rIn = size.minDimension * 0.24f
        for (i in 0 until 6) {
            val angle = i * PI / 3.0 + PI / 6.0
            drawLine(
                color = color,
                start = Offset(cx + (cos(angle) * rIn).toFloat(), cy + (sin(angle) * rIn).toFloat()),
                end = Offset(cx + (cos(angle) * rOut).toFloat(), cy + (sin(angle) * rOut).toFloat()),
                strokeWidth = size.minDimension * 0.13f,
                cap = StrokeCap.Round
            )
        }
        drawCircle(
            color = color,
            radius = size.minDimension * 0.30f,
            center = Offset(cx, cy),
            style = stroke(0.11f)
        )
        drawCircle(color = color, radius = size.minDimension * 0.055f, center = Offset(cx, cy))
    }
}

@Composable
fun ShieldIcon(color: Color, modifier: Modifier = Modifier, ok: Boolean = true) {
    Canvas(modifier.size(22.dp)) {
        val shield = Path().apply {
            moveTo(fx(0.50f), fy(0.06f))
            lineTo(fx(0.82f), fy(0.18f))
            lineTo(fx(0.82f), fy(0.48f))
            cubicTo(fx(0.82f), fy(0.72f), fx(0.68f), fy(0.86f), fx(0.50f), fy(0.95f))
            cubicTo(fx(0.32f), fy(0.86f), fx(0.18f), fy(0.72f), fx(0.18f), fy(0.48f))
            lineTo(fx(0.18f), fy(0.18f))
            close()
        }
        drawPath(shield, color, style = stroke())
        if (ok) {
            val check = Path().apply {
                moveTo(fx(0.36f), fy(0.52f))
                lineTo(fx(0.47f), fy(0.65f))
                lineTo(fx(0.66f), fy(0.38f))
            }
            drawPath(check, color, style = stroke(0.10f))
        } else {
            drawLine(color, Offset(fx(0.39f), fy(0.41f)), Offset(fx(0.61f), fy(0.63f)),
                strokeWidth = size.minDimension * 0.10f, cap = StrokeCap.Round)
            drawLine(color, Offset(fx(0.61f), fy(0.41f)), Offset(fx(0.39f), fy(0.63f)),
                strokeWidth = size.minDimension * 0.10f, cap = StrokeCap.Round)
        }
    }
}

@Composable
fun SearchIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        drawCircle(
            color = color,
            radius = size.minDimension * 0.26f,
            center = Offset(fx(0.42f), fy(0.42f)),
            style = stroke()
        )
        drawLine(
            color = color,
            start = Offset(fx(0.61f), fy(0.61f)),
            end = Offset(fx(0.85f), fy(0.85f)),
            strokeWidth = size.minDimension * 0.10f,
            cap = StrokeCap.Round
        )
    }
}

@Composable
fun ListIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        for (row in listOf(0.28f, 0.50f, 0.72f)) {
            drawCircle(color = color, radius = size.minDimension * 0.05f, center = Offset(fx(0.18f), fy(row)))
            drawLine(
                color = color,
                start = Offset(fx(0.36f), fy(row)),
                end = Offset(fx(0.88f), fy(row)),
                strokeWidth = size.minDimension * 0.09f,
                cap = StrokeCap.Round
            )
        }
    }
}

@Composable
fun SparklesIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        val sparkle = Path().apply {
            moveTo(fx(0.42f), fy(0.08f))
            cubicTo(fx(0.46f), fy(0.32f), fx(0.56f), fy(0.42f), fx(0.80f), fy(0.46f))
            cubicTo(fx(0.56f), fy(0.50f), fx(0.46f), fy(0.60f), fx(0.42f), fy(0.86f))
            cubicTo(fx(0.38f), fy(0.60f), fx(0.28f), fy(0.50f), fx(0.06f), fy(0.46f))
            cubicTo(fx(0.28f), fy(0.42f), fx(0.38f), fy(0.32f), fx(0.42f), fy(0.08f))
            close()
        }
        drawPath(sparkle, color, style = stroke(0.085f))
        drawCircle(
            color = color,
            radius = size.minDimension * 0.06f,
            center = Offset(fx(0.80f), fy(0.20f))
        )
        drawCircle(
            color = color,
            radius = size.minDimension * 0.045f,
            center = Offset(fx(0.84f), fy(0.74f))
        )
    }
}

@Composable
fun ClockIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        drawCircle(
            color = color,
            radius = size.minDimension * 0.36f,
            center = Offset(fx(0.50f), fy(0.50f)),
            style = stroke()
        )
        drawLine(color, Offset(fx(0.50f), fy(0.50f)), Offset(fx(0.50f), fy(0.29f)),
            strokeWidth = size.minDimension * 0.09f, cap = StrokeCap.Round)
        drawLine(color, Offset(fx(0.50f), fy(0.50f)), Offset(fx(0.66f), fy(0.59f)),
            strokeWidth = size.minDimension * 0.09f, cap = StrokeCap.Round)
    }
}

@Composable
fun WrenchIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        withTransform({ rotate(-38f) }) {
            drawArc(
                color = color,
                startAngle = -115f,
                sweepAngle = 250f,
                useCenter = false,
                topLeft = Offset(fx(0.30f), fy(0.04f)),
                size = Size(fx(0.40f), fy(0.40f)),
                style = stroke(0.13f)
            )
            drawLine(
                color = color,
                start = Offset(fx(0.50f), fy(0.40f)),
                end = Offset(fx(0.50f), fy(0.92f)),
                strokeWidth = size.minDimension * 0.13f,
                cap = StrokeCap.Round
            )
            drawCircle(
                color = color,
                radius = size.minDimension * 0.045f,
                center = Offset(fx(0.50f), fy(0.88f))
            )
        }
    }
}

private data class ConfettiPiece(
    val x: Float,
    val y: Float,
    val size: Float,
    val color: Color,
    val baseAngle: Float,
    val spin: Float,
    val shape: Int,
    val phase: Float,
    val drift: Float,
    val sway: Float
)

/**
 * Slow drifting confetti (squares, 4-point stars, dots) drawn behind the
 * content in the style of the source design. Particles and shapes are built
 * once and only translated/rotated per frame, so the animation stays cheap.
 */
@Composable
fun ConfettiBackground(modifier: Modifier = Modifier, enabled: Boolean = true) {
    if (!enabled) return
    val palette = remember {
        listOf(
            Color(0xFF2DD4BF), Color(0xFF7C4DFF), Color(0xFF00E5FF),
            Color(0xFF8FA3BF), Color(0xFF5EEAD4)
        )
    }
    val pieces = remember {
        val rnd = Random(20241219)
        List(24) {
            ConfettiPiece(
                x = rnd.nextFloat(),
                y = rnd.nextFloat(),
                size = 0.010f + rnd.nextFloat() * 0.016f,
                color = palette[rnd.nextInt(palette.size)]
                    .copy(alpha = 0.14f + rnd.nextFloat() * 0.12f),
                baseAngle = rnd.nextFloat() * 360f,
                spin = if (rnd.nextBoolean()) 1f else -1f,
                shape = rnd.nextInt(3),
                phase = rnd.nextFloat(),
                drift = 0.025f + rnd.nextFloat() * 0.035f,
                sway = 0.008f + rnd.nextFloat() * 0.014f
            )
        }
    }
    val unitStar = remember {
        Path().apply {
            moveTo(0f, -1f)
            lineTo(0.22f, -0.22f)
            lineTo(1f, 0f)
            lineTo(0.22f, 0.22f)
            lineTo(0f, 1f)
            lineTo(-0.22f, 0.22f)
            lineTo(-1f, 0f)
            lineTo(-0.22f, -0.22f)
            close()
        }
    }
    // Honor the system "Remove animations" setting: when the animator duration
    // scale is 0, freeze the pieces instead of looping. phase 1f is visually
    // identical to 0f (the drift and spin are periodic over a full cycle), so
    // the confetti stays as a static texture with no motion and no per-frame work.
    val context = LocalContext.current
    val animationsEnabled = remember(context) {
        runCatching {
            Settings.Global.getFloat(
                context.contentResolver,
                Settings.Global.ANIMATOR_DURATION_SCALE,
                1f
            ) > 0f
        }.getOrDefault(true)
    }
    val transition = rememberInfiniteTransition(label = "confetti")
    val phaseSpec: AnimationSpec<Float> = if (animationsEnabled) {
        infiniteRepeatable(
            animation = tween<Float>(durationMillis = 16000, easing = LinearEasing)
        )
    } else {
        snap<Float>()
    }
    val phase by transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = phaseSpec,
        label = "confetti-phase"
    )
    Canvas(modifier) {
        val w = size.width
        val h = size.height
        if (w <= 0f || h <= 0f) return@Canvas
        val minSide = size.minDimension
        val cycle = phase.toDouble() * 2.0 * PI
        for (p in pieces) {
            val t = cycle + p.phase * 2.0 * PI
            val cx = (p.x + sin(t).toFloat() * p.sway) * w
            val yy = p.y * (1f - 2f * p.drift) + p.drift + cos(t).toFloat() * p.drift
            val s = p.size * minSide
            val angle = p.baseAngle + phase * 360f * p.spin
            withTransform({
                translate(cx, yy * h)
                rotate(angle, pivot = Offset.Zero)
                scale(s, s, pivot = Offset.Zero)
            }) {
                when (p.shape) {
                    0 -> drawRect(p.color, topLeft = Offset(-0.5f, -0.5f), size = Size(1f, 1f))
                    1 -> drawPath(unitStar, p.color)
                    else -> drawCircle(p.color, radius = 0.45f)
                }
            }
        }
    }
}
