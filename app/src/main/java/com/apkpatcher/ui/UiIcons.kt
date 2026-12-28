package com.apkpatcher.ui

import android.provider.Settings
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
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
import java.util.Calendar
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

private data class AmbientParticle(
    val x: Float,
    val y: Float,
    val size: Float,
    val color: Color,
    val baseAngle: Float,
    val spin: Float,
    val shape: Int,
    val phase: Float,
    /** Cycles travelled per animation loop (fall/rise speed); for confetti,
     *  the oscillation amplitude kept from the original design. */
    val speed: Float,
    val sway: Float,
    val seed: Float
)

private fun fract01(value: Float): Float {
    val r = value % 1f
    return if (r < 0f) r + 1f else r
}

private fun buildAmbientParticles(
    effect: BackgroundEffect,
    palette: List<Color>
): List<AmbientParticle> {
    val rnd = Random(20241219L + effect.ordinal * 7919L)

    fun make(
        size: Float,
        color: Color,
        speed: Float = 0f,
        sway: Float = 0.01f,
        x: Float = rnd.nextFloat(),
        y: Float = rnd.nextFloat(),
        shape: Int = 0,
        baseAngle: Float = rnd.nextFloat() * 360f,
        phase: Float = rnd.nextFloat(),
        seed: Float = rnd.nextFloat()
    ): AmbientParticle = AmbientParticle(
        x = x,
        y = y,
        size = size,
        color = color,
        baseAngle = baseAngle,
        spin = if (rnd.nextBoolean()) 1f else -1f,
        shape = shape,
        phase = phase,
        speed = speed,
        sway = sway,
        seed = seed
    )

    fun pick(colors: List<Color>): Color = colors[rnd.nextInt(colors.size)]

    val sakuraColors = listOf(
        Color(0xFFFFBCD9), Color(0xFFFF9EC7), Color(0xFFFFD1E8)
    )
    val leafColors = listOf(
        Color(0xFFFF8C42), Color(0xFFE4572E), Color(0xFFF2B134), Color(0xFFC0392B)
    )
    val heartColors = listOf(
        Color(0xFFFF6B9D), Color(0xFFFF4757), Color(0xFFFF8FA3)
    )
    val emberColors = listOf(
        Color(0xFFFF9F43), Color(0xFFFF6B35), Color(0xFFFECA57),
        Color(0xFFFF4757), Color(0xFFFFD93D)
    )

    return when (effect) {
        BackgroundEffect.CONFETTI, BackgroundEffect.SEASONAL -> List(72) {
            make(
                size = 0.010f + rnd.nextFloat() * 0.016f,
                color = pick(palette).copy(alpha = 0.16f + rnd.nextFloat() * 0.16f),
                speed = 0.025f + rnd.nextFloat() * 0.035f,
                sway = 0.008f + rnd.nextFloat() * 0.014f,
                shape = rnd.nextInt(3)
            )
        }
        BackgroundEffect.SNOW -> List(90) {
            make(
                size = 0.004f + rnd.nextFloat() * 0.009f,
                color = Color.White.copy(alpha = 0.35f + rnd.nextFloat() * 0.55f),
                speed = 0.35f + rnd.nextFloat() * 0.65f,
                sway = 0.006f + rnd.nextFloat() * 0.016f
            )
        }
        BackgroundEffect.RAIN -> List(110) {
            make(
                size = 0.006f + rnd.nextFloat() * 0.008f,
                color = Color(0xFFAFD8FF).copy(alpha = 0.18f + rnd.nextFloat() * 0.30f),
                speed = 2.2f + rnd.nextFloat() * 2.8f,
                sway = 0f
            )
        }
        BackgroundEffect.SAKURA -> List(40) {
            make(
                size = 0.011f + rnd.nextFloat() * 0.011f,
                color = pick(sakuraColors).copy(alpha = 0.55f + rnd.nextFloat() * 0.35f),
                speed = 0.30f + rnd.nextFloat() * 0.40f,
                sway = 0.018f + rnd.nextFloat() * 0.035f
            )
        }
        BackgroundEffect.LEAVES -> List(36) {
            make(
                size = 0.013f + rnd.nextFloat() * 0.012f,
                color = pick(leafColors).copy(alpha = 0.60f + rnd.nextFloat() * 0.30f),
                speed = 0.35f + rnd.nextFloat() * 0.45f,
                sway = 0.014f + rnd.nextFloat() * 0.028f
            )
        }
        BackgroundEffect.FIREFLIES -> List(48) {
            make(
                size = 0.004f + rnd.nextFloat() * 0.005f,
                color = Color(0xFFFFF59D),
                speed = 0f,
                sway = 0.020f + rnd.nextFloat() * 0.050f
            )
        }
        BackgroundEffect.BUBBLES -> List(40) {
            make(
                size = 0.008f + rnd.nextFloat() * 0.014f,
                color = Color.White.copy(alpha = 0.30f + rnd.nextFloat() * 0.35f),
                speed = 0.35f + rnd.nextFloat() * 0.55f,
                sway = 0.010f + rnd.nextFloat() * 0.022f
            )
        }
        BackgroundEffect.EMBERS -> {
            // Sparks cluster around a few columns (like the reference Live FX
            // photo) instead of spreading uniformly across the screen.
            val centers = List(3) { 0.12f + rnd.nextFloat() * 0.76f }
            List(80) {
                val center = centers[rnd.nextInt(centers.size)]
                val clusteredX = (center +
                    (rnd.nextFloat() + rnd.nextFloat() + rnd.nextFloat() - 1.5f) * 0.22f)
                    .coerceIn(0f, 1f)
                make(
                    size = 0.004f + rnd.nextFloat() * 0.007f,
                    color = pick(emberColors)
                        .copy(alpha = 0.50f + rnd.nextFloat() * 0.50f),
                    speed = 0.70f + rnd.nextFloat() * 1.30f,
                    sway = 0.010f + rnd.nextFloat() * 0.022f,
                    x = clusteredX
                )
            }
        }
        BackgroundEffect.TWINKLE -> List(70) {
            make(
                size = 0.006f + rnd.nextFloat() * 0.010f,
                color = pick(palette + Color.White)
                    .copy(alpha = 0.35f + rnd.nextFloat() * 0.50f),
                speed = 0f,
                sway = 0f
            )
        }
        BackgroundEffect.HEARTS -> List(30) {
            make(
                size = 0.012f + rnd.nextFloat() * 0.009f,
                color = pick(heartColors).copy(alpha = 0.50f + rnd.nextFloat() * 0.35f),
                speed = 0.25f + rnd.nextFloat() * 0.30f,
                sway = 0.010f + rnd.nextFloat() * 0.018f
            )
        }
        BackgroundEffect.BOKEH -> List(14) {
            make(
                size = 0.070f + rnd.nextFloat() * 0.090f,
                color = pick(palette).copy(alpha = 0.05f + rnd.nextFloat() * 0.08f),
                speed = 0f,
                sway = 0.020f + rnd.nextFloat() * 0.035f
            )
        }
        BackgroundEffect.SHOOTING_STARS -> List(5) {
            make(
                size = 0.010f,
                color = Color.White,
                speed = 0f,
                sway = 0f,
                x = 0.35f + rnd.nextFloat() * 0.60f,
                y = 0.03f + rnd.nextFloat() * 0.32f
            )
        }
        BackgroundEffect.FIREWORKS -> {
            val bursts = 6
            val sparksPerBurst = 14
            val centersX = List(bursts) { 0.15f + rnd.nextFloat() * 0.70f }
            val centersY = List(bursts) { 0.15f + rnd.nextFloat() * 0.45f }
            val burstColors = List(bursts) { pick(palette) }
            List(bursts * sparksPerBurst) { index ->
                val burst = index / sparksPerBurst
                val spark = index % sparksPerBurst
                make(
                    size = 0.005f + rnd.nextFloat() * 0.004f,
                    color = burstColors[burst],
                    speed = 0f,
                    sway = 0f,
                    x = centersX[burst],
                    y = centersY[burst],
                    baseAngle = spark * 360f / sparksPerBurst +
                        (rnd.nextFloat() - 0.5f) * 24f,
                    phase = burst.toFloat() / bursts,
                    seed = 0.35f + rnd.nextFloat() * 0.85f
                )
            }
        }
        BackgroundEffect.FEATHERS -> List(28) {
            make(
                size = 0.014f + rnd.nextFloat() * 0.011f,
                color = Color.White.copy(alpha = 0.40f + rnd.nextFloat() * 0.28f),
                speed = 0.18f + rnd.nextFloat() * 0.24f,
                sway = 0.030f + rnd.nextFloat() * 0.040f
            )
        }
    }
}

/**
 * Draws the selected ambient particle effect behind the content. The
 * animation loop is shared; each effect interprets the particle motion
 * (falling, rising, wandering, pulsing, bursts) in its own way.
 */
@Composable
fun AmbientBackground(
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    effect: BackgroundEffect = BackgroundEffect.CONFETTI,
    sizeScale: Float = 1f,
    glowScale: Float = 1f
) {
    if (!enabled) return
    val safeSizeScale = sizeScale.coerceIn(0.25f, 3f)
    val safeGlowScale = glowScale.coerceIn(0f, 2.5f)
    val accent = accentColor()
    val teal = tealColor()
    val purple = purpleColor()
    val gold = goldColor()
    val palette = remember(accent, teal, purple, gold) {
        listOf(teal, purple, accent, gold)
    }
    val calendar = remember { Calendar.getInstance() }
    val resolved = resolvedBackgroundEffect(
        effect,
        calendar.get(Calendar.MONTH),
        calendar.get(Calendar.DAY_OF_MONTH)
    )
    val particles = remember(resolved, palette) { buildAmbientParticles(resolved, palette) }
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
    val petalPath = remember {
        Path().apply {
            moveTo(0f, -1f)
            quadraticTo(0.85f, -0.25f, 0f, 1f)
            quadraticTo(-0.85f, -0.25f, 0f, -1f)
            close()
        }
    }
    val heartPath = remember {
        Path().apply {
            moveTo(0f, 0.85f)
            cubicTo(-1.05f, 0.10f, -0.65f, -0.85f, 0f, -0.35f)
            cubicTo(0.65f, -0.85f, 1.05f, 0.10f, 0f, 0.85f)
            close()
        }
    }
    val featherPath = remember {
        Path().apply {
            moveTo(0f, -1f)
            quadraticTo(0.45f, -0.30f, 0f, 1f)
            quadraticTo(-0.45f, -0.30f, 0f, -1f)
            close()
        }
    }
    // Honor the system "Remove animations" setting: when the animator duration
    // scale is 0, hold the particles still instead of looping them.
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
    val transition = rememberInfiniteTransition(label = "ambient")
    val animatedPhase by transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 16000, easing = LinearEasing)
        ),
        label = "ambient-phase"
    )
    // When "Remove animations" is on, hold the particles at their start pose
    // instead of following the loop.
    val phase = if (animationsEnabled) animatedPhase else 0f
    Canvas(modifier) {
        val w = size.width
        val h = size.height
        if (w <= 0f || h <= 0f) return@Canvas
        val minSide = size.minDimension
        val cycle = phase.toDouble() * 2.0 * PI
        for (p in particles) {
            val t = cycle + p.phase * 2.0 * PI
            val s = p.size * minSide * safeSizeScale
            when (resolved) {
                BackgroundEffect.CONFETTI, BackgroundEffect.SEASONAL -> {
                    val cx = (p.x + sin(t).toFloat() * p.sway) * w
                    val yy = p.y * (1f - 2f * p.speed) + p.speed +
                        cos(t).toFloat() * p.speed
                    val angle = p.baseAngle + phase * 360f * p.spin
                    withTransform({
                        translate(cx, yy * h)
                        rotate(angle, pivot = Offset.Zero)
                        scale(s, s, pivot = Offset.Zero)
                    }) {
                        when (p.shape) {
                            0 -> drawRect(
                                p.color,
                                topLeft = Offset(-0.5f, -0.5f),
                                size = Size(1f, 1f)
                            )
                            1 -> drawPath(unitStar, p.color)
                            else -> drawCircle(p.color, radius = 0.45f)
                        }
                    }
                }
                BackgroundEffect.SNOW -> {
                    val yy = fract01(p.y + phase * p.speed)
                    val cx = (p.x + sin(t).toFloat() * p.sway) * w
                    val twinkle = 0.75f + 0.25f * sin(t * 3.0).toFloat()
                    drawCircle(
                        p.color.copy(alpha = p.color.alpha * twinkle),
                        radius = s * 0.5f,
                        center = Offset(cx, yy * h)
                    )
                }
                BackgroundEffect.RAIN -> {
                    val yy = fract01(p.y + phase * p.speed)
                    val cx = fract01(p.x - yy * 0.12f) * w
                    val len = (0.035f + p.seed * 0.030f) * h
                    val dx = len * 0.38f
                    val cy = yy * h
                    drawLine(
                        p.color,
                        start = Offset(cx - dx / 2f, cy - len / 2f),
                        end = Offset(cx + dx / 2f, cy + len / 2f),
                        strokeWidth = 1f + p.seed * 1.4f,
                        cap = StrokeCap.Round
                    )
                }
                BackgroundEffect.SAKURA, BackgroundEffect.LEAVES -> {
                    val yy = fract01(p.y + phase * p.speed)
                    val flutter = if (resolved == BackgroundEffect.SAKURA) 1.7 else 1.3
                    val cx = (p.x + sin(t * flutter).toFloat() * p.sway * 1.6f) * w
                    val spinFactor = if (resolved == BackgroundEffect.SAKURA) 0.5f else 1.2f
                    val angle = p.baseAngle + phase * 360f * p.spin * spinFactor +
                        sin(t * 2.0).toFloat() * 35f
                    withTransform({
                        translate(cx, yy * h)
                        rotate(angle, pivot = Offset.Zero)
                        scale(s, s, pivot = Offset.Zero)
                    }) {
                        drawPath(petalPath, p.color)
                    }
                }
                BackgroundEffect.HEARTS -> {
                    val yy = fract01(p.y + phase * p.speed)
                    val cx = (p.x + sin(t * 1.5).toFloat() * p.sway) * w
                    val angle = sin(t * 1.5).toFloat() * 18f
                    withTransform({
                        translate(cx, yy * h)
                        rotate(angle, pivot = Offset.Zero)
                        scale(s, s, pivot = Offset.Zero)
                    }) {
                        drawPath(heartPath, p.color)
                    }
                }
                BackgroundEffect.FEATHERS -> {
                    val yy = fract01(p.y + phase * p.speed)
                    val cx = (p.x + sin(t * 0.9).toFloat() * p.sway) * w
                    val angle = sin(t * 1.2).toFloat() * 30f
                    withTransform({
                        translate(cx, yy * h)
                        rotate(angle, pivot = Offset.Zero)
                        scale(s, s, pivot = Offset.Zero)
                    }) {
                        drawPath(featherPath, p.color)
                        drawLine(
                            p.color.copy(alpha = p.color.alpha * 0.8f),
                            start = Offset(0f, -0.9f),
                            end = Offset(0f, 1f),
                            strokeWidth = 0.07f,
                            cap = StrokeCap.Round
                        )
                    }
                }
                BackgroundEffect.FIREFLIES -> {
                    val wander = p.seed * 2.0 * PI
                    val cx = (p.x + sin(t * 0.6 + wander).toFloat() * p.sway) * w
                    val cy = (p.y + cos(t * 0.45 + wander).toFloat() * p.sway * 0.7f) * h
                    val pulse = (sin(t * 2.2 + p.phase * 6.28318).toFloat() + 1f) / 2f
                    val center = Offset(cx, cy)
                    drawCircle(
                        p.color.copy(
                            alpha = (pulse * 0.28f * safeGlowScale).coerceIn(0f, 1f)
                        ),
                        radius = s * 2.4f,
                        center = center
                    )
                    drawCircle(
                        p.color.copy(alpha = 0.25f + 0.75f * pulse),
                        radius = s * (0.7f + 0.4f * pulse),
                        center = center
                    )
                }
                BackgroundEffect.BUBBLES -> {
                    val yy = 1f - fract01(p.y + phase * p.speed)
                    val cx = (p.x + sin(t).toFloat() * p.sway) * w
                    val cy = yy * h
                    drawCircle(
                        p.color.copy(alpha = p.color.alpha * 0.22f),
                        radius = s,
                        center = Offset(cx, cy)
                    )
                    drawCircle(
                        p.color,
                        radius = s,
                        center = Offset(cx, cy),
                        style = Stroke(width = (s * 0.10f).coerceAtLeast(1f))
                    )
                    drawCircle(
                        Color.White.copy(alpha = 0.45f),
                        radius = s * 0.16f,
                        center = Offset(cx - s * 0.32f, cy - s * 0.32f)
                    )
                }
                BackgroundEffect.EMBERS -> {
                    // Glowing spark streaks (reference Live FX look): soft halo,
                    // tapered trail behind the rising head, bright core.
                    val yy = 1f - fract01(p.y + phase * p.speed)
                    val cx = (p.x + sin(t * 2.0 + p.seed * 10.0).toFloat() * p.sway * 1.8f) * w
                    val cy = yy * h
                    val flicker = (0.55f + 0.45f *
                        sin(t * 7.0 + p.phase * 20.0).toFloat() *
                        sin(t * 3.1).toFloat()).coerceIn(0.15f, 1f)
                    val head = Offset(cx, cy)
                    val trailLen = (0.018f + p.seed * 0.030f) * h *
                        safeSizeScale * (0.7f + 0.3f * flicker)
                    val trail = Offset(cx + trailLen * 0.24f, cy + trailLen)
                    val core = if (p.seed > 0.55f) Color(0xFFFFE082) else p.color
                    drawCircle(
                        p.color.copy(
                            alpha = (p.color.alpha * flicker * 0.16f * safeGlowScale)
                                .coerceIn(0f, 1f)
                        ),
                        radius = s * 3.4f,
                        center = head
                    )
                    drawCircle(
                        p.color.copy(
                            alpha = (p.color.alpha * flicker * 0.32f * safeGlowScale)
                                .coerceIn(0f, 1f)
                        ),
                        radius = s * 1.9f,
                        center = head
                    )
                    drawLine(
                        p.color.copy(alpha = p.color.alpha * flicker * 0.55f),
                        start = trail,
                        end = head,
                        strokeWidth = (s * 0.55f).coerceAtLeast(1.4f),
                        cap = StrokeCap.Round
                    )
                    drawLine(
                        core.copy(alpha = flicker * 0.95f),
                        start = trail,
                        end = head,
                        strokeWidth = (s * 0.22f).coerceAtLeast(0.8f),
                        cap = StrokeCap.Round
                    )
                    drawCircle(
                        core.copy(alpha = flicker),
                        radius = s * 0.5f,
                        center = head
                    )
                }
                BackgroundEffect.TWINKLE -> {
                    val pulse = (sin(t * 2.5 + p.phase * 6.28318).toFloat() + 1f) / 2f
                    val scale = s * (0.5f + 0.5f * pulse)
                    withTransform({
                        translate(p.x * w, p.y * h)
                        rotate(p.baseAngle, pivot = Offset.Zero)
                        scale(scale, scale, pivot = Offset.Zero)
                    }) {
                        drawPath(
                            unitStar,
                            p.color.copy(alpha = p.color.alpha * (0.25f + 0.75f * pulse))
                        )
                    }
                }
                BackgroundEffect.BOKEH -> {
                    val cx = (p.x + sin(t * 0.5).toFloat() * p.sway) * w
                    val cy = (p.y + cos(t * 0.4).toFloat() * p.sway) * h
                    val pulse = 0.8f + 0.2f * sin(t + p.phase * 6.28318).toFloat()
                    drawCircle(
                        p.color.copy(alpha = p.color.alpha * pulse),
                        radius = s,
                        center = Offset(cx, cy)
                    )
                }
                BackgroundEffect.SHOOTING_STARS -> {
                    val local = fract01(phase + p.phase)
                    if (local < 0.16f) {
                        val prog = local / 0.16f
                        val fade = sin(PI * prog.toDouble()).toFloat().coerceIn(0f, 1f)
                        val headX = (p.x - prog * 0.38f) * w
                        val headY = (p.y + prog * 0.20f) * h
                        val tailLen = 0.16f * w * (0.4f + 0.6f * fade)
                        val head = Offset(headX, headY)
                        drawLine(
                            Color.White.copy(alpha = 0.85f * fade),
                            start = Offset(headX + tailLen * 0.88f, headY - tailLen * 0.47f),
                            end = head,
                            strokeWidth = 2.5f,
                            cap = StrokeCap.Round
                        )
                        drawCircle(
                            Color.White.copy(alpha = fade),
                            radius = 2.5f + 2f * fade,
                            center = head
                        )
                    }
                }
                BackgroundEffect.FIREWORKS -> {
                    val local = fract01(phase * 3f + p.phase)
                    val radians = p.baseAngle * PI / 180.0
                    val maxDist = (0.10f + p.seed * 0.14f) * minSide
                    val dist = local * maxDist
                    val droop = local * local * 0.06f * h
                    val cx = p.x * w + cos(radians).toFloat() * dist
                    val cy = p.y * h + sin(radians).toFloat() * dist + droop
                    val fade = (1f - local).coerceIn(0f, 1f)
                    val prevCx = p.x * w + cos(radians).toFloat() * dist * 0.92f
                    val prevCy = p.y * h + sin(radians).toFloat() * dist * 0.92f + droop
                    drawLine(
                        p.color.copy(alpha = p.color.alpha * fade),
                        start = Offset(prevCx, prevCy),
                        end = Offset(cx, cy),
                        strokeWidth = 1.6f,
                        cap = StrokeCap.Round
                    )
                    drawCircle(
                        p.color.copy(alpha = p.color.alpha * fade),
                        radius = s * 0.4f,
                        center = Offset(cx, cy)
                    )
                }
            }
        }
    }
}

/** Line icon for a [BackgroundEffect], drawn in the app's stroke style. */
@Composable
fun ParticleEffectIcon(
    effect: BackgroundEffect,
    color: Color,
    modifier: Modifier = Modifier
) {
    // Unit-space outlines sampled from bezier definitions. Points are
    // transformed manually when drawing so stroke widths stay true px
    // (stroking under a scale transform inflates the stroke by that scale).
    fun quadPts(
        p0: Offset, p1: Offset, p2: Offset, segments: Int = 14
    ): List<Offset> = (0..segments).map { i ->
        val t = i / segments.toFloat()
        val mt = 1f - t
        Offset(
            mt * mt * p0.x + 2 * mt * t * p1.x + t * t * p2.x,
            mt * mt * p0.y + 2 * mt * t * p1.y + t * t * p2.y
        )
    }
    fun cubicPts(
        p0: Offset, p1: Offset, p2: Offset, p3: Offset, segments: Int = 16
    ): List<Offset> = (0..segments).map { i ->
        val t = i / segments.toFloat()
        val mt = 1f - t
        Offset(
            mt * mt * mt * p0.x + 3 * mt * mt * t * p1.x +
                3 * mt * t * t * p2.x + t * t * t * p3.x,
            mt * mt * mt * p0.y + 3 * mt * mt * t * p1.y +
                3 * mt * t * t * p2.y + t * t * t * p3.y
        )
    }
    val petalPts = remember {
        quadPts(Offset(0f, -1f), Offset(0.85f, -0.25f), Offset(0f, 1f)) +
            quadPts(Offset(0f, 1f), Offset(-0.85f, -0.25f), Offset(0f, -1f))
    }
    val heartPts = remember {
        cubicPts(
            Offset(0f, 0.85f), Offset(-1.05f, 0.10f),
            Offset(-0.65f, -0.85f), Offset(0f, -0.35f)
        ) + cubicPts(
            Offset(0f, -0.35f), Offset(0.65f, -0.85f),
            Offset(1.05f, 0.10f), Offset(0f, 0.85f)
        )
    }
    val starPts = remember {
        listOf(
            Offset(0f, -1f), Offset(0.22f, -0.22f), Offset(1f, 0f),
            Offset(0.22f, 0.22f), Offset(0f, 1f), Offset(-0.22f, 0.22f),
            Offset(-1f, 0f), Offset(-0.22f, -0.22f)
        )
    }
    val flamePts = remember {
        cubicPts(
            Offset(0f, -1f), Offset(0.55f, -0.20f),
            Offset(0.78f, 0.35f), Offset(0f, 1f)
        ) + cubicPts(
            Offset(0f, 1f), Offset(-0.78f, 0.35f),
            Offset(-0.55f, -0.20f), Offset(0f, -1f)
        )
    }
    Canvas(modifier) {
        val cx = size.width / 2f
        val cy = size.height / 2f
        val u = size.minDimension
        val stroke = Stroke(
            width = u * 0.09f,
            cap = StrokeCap.Round,
            join = StrokeJoin.Round
        )

        fun drawUnit(
            pts: List<Offset>,
            scaleX: Float,
            scaleY: Float,
            angle: Float = 0f,
            filled: Boolean,
            centerX: Float = cx,
            centerY: Float = cy
        ) {
            val rad = angle * PI / 180.0
            val cosA = cos(rad).toFloat()
            val sinA = sin(rad).toFloat()
            val path = Path().apply {
                pts.forEachIndexed { index, pt ->
                    val x = centerX + (pt.x * cosA - pt.y * sinA) * scaleX
                    val y = centerY + (pt.x * sinA + pt.y * cosA) * scaleY
                    if (index == 0) moveTo(x, y) else lineTo(x, y)
                }
                close()
            }
            if (filled) drawPath(path, color) else drawPath(path, color, style = stroke)
        }

        fun spoke(angleDeg: Double, r0: Float, r1: Float) {
            val rad = angleDeg * PI / 180.0
            drawLine(
                color,
                start = Offset(
                    cx + cos(rad).toFloat() * r0,
                    cy + sin(rad).toFloat() * r0
                ),
                end = Offset(
                    cx + cos(rad).toFloat() * r1,
                    cy + sin(rad).toFloat() * r1
                ),
                strokeWidth = u * 0.09f,
                cap = StrokeCap.Round
            )
        }

        when (effect) {
            BackgroundEffect.CONFETTI -> {
                withTransform({
                    translate(cx - 0.16f * u, cy - 0.04f * u)
                    rotate(-18f, pivot = Offset.Zero)
                }) {
                    drawRect(
                        color,
                        topLeft = Offset(-0.16f * u, -0.13f * u),
                        size = Size(0.32f * u, 0.26f * u),
                        style = stroke
                    )
                }
                drawCircle(
                    color,
                    radius = 0.08f * u,
                    center = Offset(cx + 0.24f * u, cy - 0.22f * u)
                )
                drawUnit(
                    pts = starPts, scaleX = 0.13f * u, scaleY = 0.13f * u,
                    filled = true, centerX = cx + 0.22f * u, centerY = cy + 0.24f * u
                )
            }
            BackgroundEffect.SNOW -> {
                spoke(90.0, 0f, 0.40f * u)
                spoke(30.0, 0f, 0.40f * u)
                spoke(150.0, 0f, 0.40f * u)
                drawCircle(color, radius = 0.06f * u, center = Offset(cx, cy))
            }
            BackgroundEffect.RAIN -> {
                drawArc(
                    color, startAngle = 180f, sweepAngle = 180f, useCenter = false,
                    topLeft = Offset(cx - 0.34f * u, cy - 0.38f * u),
                    size = Size(0.68f * u, 0.52f * u), style = stroke
                )
                drawLine(
                    color,
                    start = Offset(cx - 0.36f * u, cy - 0.12f * u),
                    end = Offset(cx + 0.36f * u, cy - 0.12f * u),
                    strokeWidth = u * 0.09f, cap = StrokeCap.Round
                )
                for (dx in listOf(-0.22f, 0f, 0.22f)) {
                    drawLine(
                        color,
                        start = Offset(cx + dx * u, cy + 0.02f * u),
                        end = Offset(cx + dx * u - 0.05f * u, cy + 0.22f * u),
                        strokeWidth = u * 0.08f, cap = StrokeCap.Round
                    )
                }
            }
            BackgroundEffect.SAKURA -> {
                drawUnit(
                    pts = petalPts, scaleX = 0.30f * u, scaleY = 0.40f * u,
                    angle = -20f, filled = false
                )
                drawLine(
                    color,
                    start = Offset(cx, cy - 0.30f * u),
                    end = Offset(cx, cy + 0.30f * u),
                    strokeWidth = u * 0.07f, cap = StrokeCap.Round
                )
            }
            BackgroundEffect.LEAVES -> {
                drawUnit(
                    pts = petalPts, scaleX = 0.32f * u, scaleY = 0.42f * u,
                    angle = 35f, filled = false
                )
                drawLine(
                    color,
                    start = Offset(cx - 0.18f * u, cy + 0.24f * u),
                    end = Offset(cx + 0.18f * u, cy - 0.24f * u),
                    strokeWidth = u * 0.07f, cap = StrokeCap.Round
                )
            }
            BackgroundEffect.FIREFLIES -> {
                val halo = color.copy(alpha = color.alpha * 0.45f)
                drawCircle(
                    halo, radius = 0.17f * u,
                    center = Offset(cx - 0.18f * u, cy + 0.08f * u), style = stroke
                )
                drawCircle(
                    color, radius = 0.07f * u,
                    center = Offset(cx - 0.18f * u, cy + 0.08f * u)
                )
                drawCircle(
                    halo, radius = 0.12f * u,
                    center = Offset(cx + 0.24f * u, cy - 0.20f * u), style = stroke
                )
                drawCircle(
                    color, radius = 0.05f * u,
                    center = Offset(cx + 0.24f * u, cy - 0.20f * u)
                )
            }
            BackgroundEffect.BUBBLES -> {
                drawCircle(
                    color, radius = 0.28f * u,
                    center = Offset(cx - 0.10f * u, cy + 0.08f * u), style = stroke
                )
                drawCircle(
                    color, radius = 0.15f * u,
                    center = Offset(cx + 0.22f * u, cy - 0.24f * u), style = stroke
                )
                drawCircle(
                    color, radius = 0.10f * u,
                    center = Offset(cx - 0.30f * u, cy - 0.26f * u), style = stroke
                )
            }
            BackgroundEffect.EMBERS -> {
                drawUnit(
                    pts = flamePts, scaleX = 0.32f * u, scaleY = 0.42f * u, filled = false
                )
                drawUnit(
                    pts = flamePts, scaleX = 0.14f * u, scaleY = 0.18f * u,
                    filled = true, centerY = cy + 0.16f * u
                )
            }
            BackgroundEffect.TWINKLE -> {
                drawUnit(
                    pts = starPts, scaleX = 0.34f * u, scaleY = 0.34f * u,
                    filled = true, centerX = cx - 0.08f * u, centerY = cy - 0.06f * u
                )
                drawUnit(
                    pts = starPts, scaleX = 0.15f * u, scaleY = 0.15f * u,
                    filled = true, centerX = cx + 0.26f * u, centerY = cy + 0.22f * u
                )
            }
            BackgroundEffect.HEARTS ->
                drawUnit(pts = heartPts, scaleX = 0.38f * u, scaleY = 0.38f * u, filled = false)
            BackgroundEffect.BOKEH -> {
                drawCircle(
                    color, radius = 0.34f * u, center = Offset(cx, cy), style = stroke
                )
                drawCircle(
                    color, radius = 0.08f * u,
                    center = Offset(cx + 0.16f * u, cy - 0.18f * u)
                )
            }
            BackgroundEffect.SHOOTING_STARS -> {
                drawLine(
                    color,
                    start = Offset(cx + 0.34f * u, cy - 0.32f * u),
                    end = Offset(cx - 0.12f * u, cy + 0.14f * u),
                    strokeWidth = u * 0.10f, cap = StrokeCap.Round
                )
                drawUnit(
                    pts = starPts, scaleX = 0.14f * u, scaleY = 0.14f * u,
                    filled = true, centerX = cx + 0.34f * u, centerY = cy - 0.32f * u
                )
            }
            BackgroundEffect.FIREWORKS -> {
                for (angle in listOf(0.0, 45.0, 90.0, 135.0, 180.0, 225.0, 270.0, 315.0)) {
                    spoke(angle, 0.13f * u, 0.38f * u)
                }
                drawCircle(color, radius = 0.07f * u, center = Offset(cx, cy))
            }
            BackgroundEffect.FEATHERS -> {
                drawUnit(
                    pts = petalPts, scaleX = 0.20f * u, scaleY = 0.42f * u,
                    angle = -25f, filled = false
                )
                drawLine(
                    color,
                    start = Offset(cx - 0.13f * u, cy + 0.30f * u),
                    end = Offset(cx + 0.13f * u, cy - 0.30f * u),
                    strokeWidth = u * 0.07f, cap = StrokeCap.Round
                )
            }
            BackgroundEffect.SEASONAL -> {
                drawRoundRect(
                    color,
                    topLeft = Offset(cx - 0.34f * u, cy - 0.28f * u),
                    size = Size(0.68f * u, 0.58f * u),
                    cornerRadius = CornerRadius(0.08f * u, 0.08f * u),
                    style = stroke
                )
                drawLine(
                    color,
                    start = Offset(cx - 0.34f * u, cy - 0.10f * u),
                    end = Offset(cx + 0.34f * u, cy - 0.10f * u),
                    strokeWidth = u * 0.08f, cap = StrokeCap.Round
                )
                drawLine(
                    color,
                    start = Offset(cx - 0.18f * u, cy - 0.42f * u),
                    end = Offset(cx - 0.18f * u, cy - 0.28f * u),
                    strokeWidth = u * 0.08f, cap = StrokeCap.Round
                )
                drawLine(
                    color,
                    start = Offset(cx + 0.18f * u, cy - 0.42f * u),
                    end = Offset(cx + 0.18f * u, cy - 0.28f * u),
                    strokeWidth = u * 0.08f, cap = StrokeCap.Round
                )
                for ((dx, dy) in listOf(
                    -0.18f to 0.08f, 0f to 0.08f, 0.18f to 0.08f,
                    -0.09f to 0.22f, 0.09f to 0.22f
                )) {
                    drawCircle(
                        color, radius = 0.05f * u,
                        center = Offset(cx + dx * u, cy + dy * u)
                    )
                }
            }
        }
    }
}

/** Backwards-compatible name for the original falling-confetti background. */
@Composable
fun ConfettiBackground(
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    effect: BackgroundEffect = BackgroundEffect.CONFETTI,
    sizeScale: Float = 1f,
    glowScale: Float = 1f
) {
    AmbientBackground(
        modifier = modifier,
        enabled = enabled,
        effect = effect,
        sizeScale = sizeScale,
        glowScale = glowScale
    )
}
