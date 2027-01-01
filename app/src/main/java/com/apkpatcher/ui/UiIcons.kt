package com.apkpatcher.ui

import android.graphics.Canvas as AndroidCanvas
import android.app.ActivityManager
import androidx.compose.ui.platform.LocalContext
import com.apkpatcher.util.MemoryWatchdogLogic
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.core.graphics.createBitmap
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.res.painterResource
import com.apkpatcher.R
import com.apkpatcher.ui.particles.CircuitField
import com.apkpatcher.ui.particles.ConstellationField
import com.apkpatcher.ui.particles.SparkBurst
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.compose.ui.unit.dp
import java.util.Calendar
import java.util.Random
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.roundToInt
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
fun BatteryIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        val body = Path().apply {
            moveTo(fx(0.10f), fy(0.33f))
            lineTo(fx(0.76f), fy(0.33f))
            lineTo(fx(0.76f), fy(0.67f))
            lineTo(fx(0.10f), fy(0.67f))
            close()
        }
        drawPath(body, color, style = stroke(0.085f))
        drawLine(
            color = color,
            start = Offset(fx(0.84f), fy(0.43f)),
            end = Offset(fx(0.84f), fy(0.57f)),
            strokeWidth = size.minDimension * 0.11f,
            cap = StrokeCap.Round
        )
        drawRect(
            color = color,
            topLeft = Offset(fx(0.18f), fy(0.42f)),
            size = Size(fx(0.32f), fy(0.16f))
        )
    }
}

@Composable
fun PaletteIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        val center = Offset(fx(0.50f), fy(0.50f))
        drawCircle(
            color = color,
            radius = size.minDimension * 0.37f,
            center = center,
            style = stroke(0.085f)
        )
        val dotRadius = size.minDimension * 0.07f
        drawCircle(color, radius = dotRadius, center = Offset(fx(0.32f), fy(0.35f)))
        drawCircle(color, radius = dotRadius, center = Offset(fx(0.50f), fy(0.27f)))
        drawCircle(color, radius = dotRadius, center = Offset(fx(0.68f), fy(0.37f)))
        drawCircle(
            color = color,
            radius = size.minDimension * 0.085f,
            center = Offset(fx(0.63f), fy(0.64f)),
            style = stroke(0.07f)
        )
    }
}

@Composable
fun RefreshIcon(color: Color, modifier: Modifier = Modifier) {
    Icon(
        painter = painterResource(R.drawable.ic_refresh),
        contentDescription = null,
        tint = color,
        modifier = modifier.size(22.dp)
    )
}

@Composable
fun CloseIcon(color: Color, modifier: Modifier = Modifier) {
    Icon(
        painter = painterResource(R.drawable.ic_close),
        contentDescription = null,
        tint = color,
        modifier = modifier.size(22.dp)
    )
}

@Composable
fun ChevronIcon(color: Color, modifier: Modifier = Modifier, expanded: Boolean = false) {
    Icon(
        painter = painterResource(
            if (expanded) R.drawable.ic_chevron_down else R.drawable.ic_chevron_right
        ),
        contentDescription = null,
        tint = color,
        modifier = modifier.size(22.dp)
    )
}

/**
 * Expand/collapse affordance for card headers: up chevron while expanded,
 * down chevron while collapsed. Vector drawable (ic_chevron_down, rotated),
 * replacing the old raw text triangle glyphs.
 */
@Composable
fun ExpandCollapseIcon(expanded: Boolean, color: Color, modifier: Modifier = Modifier) {
    val spring = rememberAppSpringBouncy<Float>()
    val rotation by animateFloatAsState(
        targetValue = if (expanded) 180f else 0f,
        animationSpec = spring,
        label = "expandCollapse"
    )
    Icon(
        painter = painterResource(R.drawable.ic_chevron_down),
        contentDescription = null,
        tint = color,
        modifier = modifier
            .size(18.dp)
            .graphicsLayer { rotationZ = rotation }
    )
}

/** Right-pointing disclosure chevron for settings/about rows. */
@Composable
fun DisclosureIcon(color: Color, modifier: Modifier = Modifier) {
    Icon(
        painter = painterResource(R.drawable.ic_chevron_right),
        contentDescription = null,
        tint = color,
        modifier = modifier.size(20.dp)
    )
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
    /** Index of [color]'s RGB in its source palette list, recorded at build
     *  time so drawing never rescans the palette per particle per frame. */
    val colorIndex: Int = 0,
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

/** Per-channel RGB lerp keeping [a]'s alpha (shading helper). */
@Composable
fun ListCheckIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        for (row in listOf(0.28f, 0.50f, 0.72f)) {
            val check = Path().apply {
                moveTo(fx(0.14f), fy(row))
                lineTo(fx(0.22f), fy(row + 0.07f))
                lineTo(fx(0.34f), fy(row - 0.08f))
            }
            drawPath(check, color, style = stroke(0.10f))
            drawLine(color, Offset(fx(0.46f), fy(row)), Offset(fx(0.86f), fy(row)),
                strokeWidth = size.minDimension * 0.09f, cap = StrokeCap.Round)
        }
    }
}

@Composable
fun BookmarkIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        val path = Path().apply {
            moveTo(fx(0.30f), fy(0.14f))
            lineTo(fx(0.70f), fy(0.14f))
            lineTo(fx(0.70f), fy(0.86f))
            lineTo(fx(0.50f), fy(0.68f))
            lineTo(fx(0.30f), fy(0.86f))
            close()
        }
        drawPath(path, color, style = stroke(0.10f))
    }
}

@Composable
fun TrashIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        val lid = Path().apply {
            moveTo(fx(0.38f), fy(0.18f))
            lineTo(fx(0.62f), fy(0.18f))
            lineTo(fx(0.58f), fy(0.28f))
            lineTo(fx(0.42f), fy(0.28f))
            close()
        }
        drawPath(lid, color, style = stroke(0.09f))
        val body = Path().apply {
            moveTo(fx(0.24f), fy(0.34f))
            lineTo(fx(0.76f), fy(0.34f))
            lineTo(fx(0.70f), fy(0.86f))
            lineTo(fx(0.30f), fy(0.86f))
            close()
        }
        drawPath(body, color, style = stroke(0.09f))
        for (x in listOf(0.42f, 0.50f, 0.58f)) {
            drawLine(color, Offset(fx(x), fy(0.44f)), Offset(fx(x), fy(0.74f)),
                strokeWidth = size.minDimension * 0.08f, cap = StrokeCap.Round)
        }
    }
}

@Composable
fun VibrateIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        val body = Path().apply {
            moveTo(fx(0.36f), fy(0.10f))
            lineTo(fx(0.64f), fy(0.10f))
            lineTo(fx(0.64f), fy(0.90f))
            lineTo(fx(0.36f), fy(0.90f))
            close()
        }
        drawPath(body, color, style = stroke(0.09f))
        for (row in listOf(0.32f, 0.50f, 0.68f)) {
            drawLine(color, Offset(fx(0.12f), fy(row)), Offset(fx(0.24f), fy(row)),
                strokeWidth = size.minDimension * 0.09f, cap = StrokeCap.Round)
            drawLine(color, Offset(fx(0.76f), fy(row)), Offset(fx(0.88f), fy(row)),
                strokeWidth = size.minDimension * 0.09f, cap = StrokeCap.Round)
        }
    }
}

@Composable
fun EyeIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        val outline = Path().apply {
            moveTo(fx(0.08f), fy(0.50f))
            quadraticTo(fx(0.50f), fy(0.14f), fx(0.92f), fy(0.50f))
            quadraticTo(fx(0.50f), fy(0.86f), fx(0.08f), fy(0.50f))
            close()
        }
        drawPath(outline, color, style = stroke(0.09f))
        drawCircle(color, radius = size.minDimension * 0.11f, center = Offset(fx(0.50f), fy(0.50f)))
    }
}

@Composable
fun EyeOffIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        val outline = Path().apply {
            moveTo(fx(0.08f), fy(0.50f))
            quadraticTo(fx(0.50f), fy(0.14f), fx(0.92f), fy(0.50f))
            quadraticTo(fx(0.50f), fy(0.86f), fx(0.08f), fy(0.50f))
            close()
        }
        drawPath(outline, color, style = stroke(0.09f))
        drawLine(color, Offset(fx(0.14f), fy(0.86f)), Offset(fx(0.86f), fy(0.14f)),
            strokeWidth = size.minDimension * 0.10f, cap = StrokeCap.Round)
    }
}

@Composable
fun DownloadIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        drawLine(color, Offset(fx(0.50f), fy(0.12f)), Offset(fx(0.50f), fy(0.66f)),
            strokeWidth = size.minDimension * 0.10f, cap = StrokeCap.Round)
        val head = Path().apply {
            moveTo(fx(0.28f), fy(0.48f))
            lineTo(fx(0.50f), fy(0.70f))
            lineTo(fx(0.72f), fy(0.48f))
        }
        drawPath(head, color, style = stroke(0.10f))
        val tray = Path().apply {
            moveTo(fx(0.18f), fy(0.66f))
            lineTo(fx(0.18f), fy(0.86f))
            lineTo(fx(0.82f), fy(0.86f))
            lineTo(fx(0.82f), fy(0.66f))
        }
        drawPath(tray, color, style = stroke(0.10f))
    }
}

@Composable
fun ExportIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        drawLine(color, Offset(fx(0.50f), fy(0.64f)), Offset(fx(0.50f), fy(0.16f)),
            strokeWidth = size.minDimension * 0.10f, cap = StrokeCap.Round)
        val head = Path().apply {
            moveTo(fx(0.28f), fy(0.38f))
            lineTo(fx(0.50f), fy(0.16f))
            lineTo(fx(0.72f), fy(0.38f))
        }
        drawPath(head, color, style = stroke(0.10f))
        val tray = Path().apply {
            moveTo(fx(0.18f), fy(0.40f))
            lineTo(fx(0.18f), fy(0.86f))
            lineTo(fx(0.82f), fy(0.86f))
            lineTo(fx(0.82f), fy(0.40f))
        }
        drawPath(tray, color, style = stroke(0.10f))
    }
}

@Composable
fun KeyIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        drawCircle(
            color = color,
            radius = size.minDimension * 0.17f,
            center = Offset(fx(0.32f), fy(0.50f)),
            style = stroke(0.10f)
        )
        drawLine(color, Offset(fx(0.45f), fy(0.50f)), Offset(fx(0.86f), fy(0.50f)),
            strokeWidth = size.minDimension * 0.10f, cap = StrokeCap.Round)
        drawLine(color, Offset(fx(0.68f), fy(0.50f)), Offset(fx(0.68f), fy(0.66f)),
            strokeWidth = size.minDimension * 0.10f, cap = StrokeCap.Round)
        drawLine(color, Offset(fx(0.82f), fy(0.50f)), Offset(fx(0.82f), fy(0.62f)),
            strokeWidth = size.minDimension * 0.10f, cap = StrokeCap.Round)
    }
}

@Composable
fun DatabaseIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        drawOval(
            color = color,
            topLeft = Offset(fx(0.18f), fy(0.14f)),
            size = Size(fx(0.64f), fy(0.20f)),
            style = stroke(0.09f)
        )
        drawLine(color, Offset(fx(0.18f), fy(0.24f)), Offset(fx(0.18f), fy(0.76f)),
            strokeWidth = size.minDimension * 0.09f, cap = StrokeCap.Round)
        drawLine(color, Offset(fx(0.82f), fy(0.24f)), Offset(fx(0.82f), fy(0.76f)),
            strokeWidth = size.minDimension * 0.09f, cap = StrokeCap.Round)
        drawArc(
            color = color,
            startAngle = 0f,
            sweepAngle = 180f,
            useCenter = false,
            topLeft = Offset(fx(0.18f), fy(0.40f)),
            size = Size(fx(0.64f), fy(0.20f)),
            style = stroke(0.09f)
        )
        drawArc(
            color = color,
            startAngle = 0f,
            sweepAngle = 180f,
            useCenter = false,
            topLeft = Offset(fx(0.18f), fy(0.66f)),
            size = Size(fx(0.64f), fy(0.20f)),
            style = stroke(0.09f)
        )
    }
}

@Composable
fun GridIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        for (top in listOf(0.14f, 0.54f)) {
            for (left in listOf(0.14f, 0.54f)) {
                drawRect(
                    color = color,
                    topLeft = Offset(fx(left), fy(top)),
                    size = Size(fx(0.32f), fy(0.32f)),
                    style = stroke(0.09f)
                )
            }
        }
    }
}

@Composable
fun GlobeIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        drawCircle(
            color = color,
            radius = size.minDimension * 0.38f,
            center = Offset(fx(0.50f), fy(0.50f)),
            style = stroke(0.09f)
        )
        drawOval(
            color = color,
            topLeft = Offset(fx(0.31f), fy(0.12f)),
            size = Size(fx(0.38f), fy(0.76f)),
            style = stroke(0.09f)
        )
        drawLine(color, Offset(fx(0.13f), fy(0.50f)), Offset(fx(0.87f), fy(0.50f)),
            strokeWidth = size.minDimension * 0.08f, cap = StrokeCap.Round)
    }
}

@Composable
fun ResetIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier.size(22.dp)) {
        drawArc(
            color = color,
            startAngle = 240f,
            sweepAngle = 280f,
            useCenter = false,
            topLeft = Offset(fx(0.22f), fy(0.20f)),
            size = Size(fx(0.56f), fy(0.56f)),
            style = stroke(0.10f)
        )
        val head = Path().apply {
            moveTo(fx(0.80f), fy(0.13f))
            lineTo(fx(0.64f), fy(0.16f))
            lineTo(fx(0.70f), fy(0.32f))
            close()
        }
        drawPath(head, color)
    }
}

internal fun colorMix(a: Color, b: Color, t: Float): Color {
    val c = t.coerceIn(0f, 1f)
    return Color(
        a.red + (b.red - a.red) * c,
        a.green + (b.green - a.green) * c,
        a.blue + (b.blue - a.blue) * c,
        a.alpha
    )
}

/**
 * Pre-rendered particle sprites: one [ImageBitmap] per shape × palette
 * color × glint phase, baked once per palette/theme change. Drawing these
 * with rotate/scale + drawImage replaces a per-particle Brush allocation
 * plus path fill on every frame. Confetti keeps its glint as 5 phases of
 * the (lit, color, shaded) gradient baked into the sprite; petals, leaves,
 * hearts and feathers bake their static 3-stop gradient once.
 */
private class ParticleSprites(
    /** shape (0 rect, 1 star, 2 circle) × color index × glint phase 0..4. */
    val confetti: Map<Triple<Int, Int, Int>, ImageBitmap>,
    val sakura: Map<Int, ImageBitmap>,
    val leaf: Map<Int, ImageBitmap>,
    val heart: Map<Int, ImageBitmap>,
    val feather: Map<Int, ImageBitmap>
)

/** Baked sprite bitmap edge in pixels. */
internal const val SPRITE_PX = 64

/** Unit-space extent of confetti and petal/heart/feather shapes. */
internal const val CONFETTI_RADIUS = 0.5f
internal const val SHAPE_RADIUS = 1f
/** The heart Bézier reaches ±1.05, so give it a hair more room. */
internal const val HEART_RADIUS = 1.05f

/** Scale applied while baking a [-r, r] shape into a [SPRITE_PX] bitmap. */
internal fun spriteBakeScale(radius: Float): Float = SPRITE_PX / (2f * radius)

/** Scale applied while drawing that bitmap back into a [-r, r] local space. */
internal fun spriteLocalScale(radius: Float): Float = 2f * radius / SPRITE_PX

private fun bakeSprite(
    sizePx: Int,
    radius: Float,
    draw: (AndroidCanvas) -> Unit
): ImageBitmap {
    val bmp = createBitmap(sizePx, sizePx)
    val canvas = AndroidCanvas(bmp)
    // Map [-radius, radius] onto the full bitmap so shapes are neither
    // squashed into the middle nor clipped at the edges.
    canvas.scale(spriteBakeScale(radius), spriteBakeScale(radius))
    canvas.translate(radius, radius)
    draw(canvas)
    return bmp.asImageBitmap()
}

private fun spritePaint(argb: Int): android.graphics.Paint =
    android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply { color = argb }

private fun argbOf(c: Color): Int = android.graphics.Color.argb(
    (c.alpha * 255f).roundToInt().coerceIn(0, 255),
    (c.red * 255f).roundToInt().coerceIn(0, 255),
    (c.green * 255f).roundToInt().coerceIn(0, 255),
    (c.blue * 255f).roundToInt().coerceIn(0, 255)
)

/**
 * Single white radial-glow sprite (gaussian-style falloff, alpha 1 at the
 * centre fading to 0 at the rim), baked once and tinted per particle via
 * ColorFilter.tint — replaces allocating a radial-gradient Brush (plus a
 * color-stops array) for every glow particle on every frame.
 */
private fun bakeGlowSprite(): ImageBitmap = bakeSprite(SPRITE_PX, 1f) { c ->
    val paint = android.graphics.Paint().apply {
        isAntiAlias = true
        shader = android.graphics.RadialGradient(
            0f, 0f, 1f,
            intArrayOf(
                argbOf(Color.White.copy(alpha = 1f)),
                argbOf(Color.White.copy(alpha = 0.64f)),
                argbOf(Color.White.copy(alpha = 0.28f)),
                argbOf(Color.White.copy(alpha = 0f))
            ),
            floatArrayOf(0f, 0.20f, 0.68f, 1f),
            android.graphics.Shader.TileMode.CLAMP
        )
    }
    c.drawCircle(0f, 0f, 1f, paint)
}

/**
 * Bokeh disc sprite: white radial profile matching the former per-frame
 * BOKEH brush (dim centre, peak near the rim, fading edge), tinted per
 * particle at draw time.
 */
private fun bakeBokehSprite(): ImageBitmap = bakeSprite(SPRITE_PX, 1f) { c ->
    val paint = android.graphics.Paint().apply {
        isAntiAlias = true
        shader = android.graphics.RadialGradient(
            0f, 0f, 1f,
            intArrayOf(
                argbOf(Color.White.copy(alpha = 0.35f)),
                argbOf(Color.White.copy(alpha = 0.85f)),
                argbOf(Color.White.copy(alpha = 1f)),
                argbOf(Color.White.copy(alpha = 0f))
            ),
            floatArrayOf(0f, 0.62f, 0.88f, 1f),
            android.graphics.Shader.TileMode.CLAMP
        )
    }
    c.drawCircle(0f, 0f, 1f, paint)
}

private val featherBarbOffsets = floatArrayOf(-0.55f, -0.25f, 0.05f, 0.35f, 0.62f)

private fun fract01(value: Float): Float {
    val r = value % 1f
    return if (r < 0f) r + 1f else r
}

private fun buildAmbientParticles(
    effect: BackgroundEffect,
    palette: List<Color>,
    softWhite: Color
): List<AmbientParticle> {
    val rnd = Random(20241219L + effect.ordinal * 7919L)

    fun make(
        size: Float,
        color: Color,
        colorIndex: Int = 0,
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
        colorIndex = colorIndex,
        baseAngle = baseAngle,
        spin = if (rnd.nextBoolean()) 1f else -1f,
        shape = shape,
        phase = phase,
        speed = speed,
        sway = sway,
        seed = seed
    )

    fun pick(colors: List<Color>): Color = colors[rnd.nextInt(colors.size)]

    /** Like [pick] but also returns the chosen index for [AmbientParticle.colorIndex]. */
    fun pickIndexed(colors: List<Color>): Pair<Int, Color> {
        val index = rnd.nextInt(colors.size)
        return index to colors[index]
    }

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
            val size = 0.016f + rnd.nextFloat() * 0.024f
            val (colorIndex, baseColor) = pickIndexed(palette)
            make(
                size = size,
                color = baseColor.copy(alpha = 0.16f + rnd.nextFloat() * 0.16f),
                colorIndex = colorIndex,
                // Cycles per 16 s: fall all the way down, not just bob in place.
                speed = 0.45f + rnd.nextFloat() * 0.55f,
                sway = 0.008f + rnd.nextFloat() * 0.014f,
                shape = rnd.nextInt(3)
            )
        }
        BackgroundEffect.SNOW -> List(90) {
            // Depth: far flakes are smaller, dimmer, and slower.
            val depth = rnd.nextFloat()
            make(
                size = 0.0035f + depth * 0.0095f,
                color = softWhite.copy(alpha = 0.25f + depth * 0.65f),
                speed = 0.30f + depth * 0.70f,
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
            val depth = rnd.nextFloat()
            val (colorIndex, baseColor) = pickIndexed(sakuraColors)
            make(
                size = 0.009f + depth * 0.013f,
                color = baseColor.copy(alpha = 0.45f + depth * 0.45f),
                colorIndex = colorIndex,
                speed = 0.26f + depth * 0.44f,
                sway = 0.018f + rnd.nextFloat() * 0.035f
            )
        }
        BackgroundEffect.LEAVES -> List(36) {
            val depth = rnd.nextFloat()
            val (colorIndex, baseColor) = pickIndexed(leafColors)
            make(
                size = 0.010f + depth * 0.015f,
                color = baseColor.copy(alpha = 0.50f + depth * 0.40f),
                colorIndex = colorIndex,
                speed = 0.30f + depth * 0.50f,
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
            val depth = rnd.nextFloat()
            make(
                size = 0.007f + depth * 0.015f,
                color = softWhite.copy(alpha = 0.22f + depth * 0.40f),
                speed = 0.30f + depth * 0.60f,
                sway = 0.010f + rnd.nextFloat() * 0.022f
            )
        }
        BackgroundEffect.EMBERS -> {
            // Sparks cluster around a few columns instead of spreading
            // uniformly across the screen.
            val centers = List(3) { 0.12f + rnd.nextFloat() * 0.76f }
            List(80) {
                val center = centers[rnd.nextInt(centers.size)]
                val clusteredX = (center +
                    (rnd.nextFloat() + rnd.nextFloat() + rnd.nextFloat() - 1.5f) * 0.22f)
                    .coerceIn(0f, 1f)
                val depth = rnd.nextFloat()
                val (colorIndex, baseColor) = pickIndexed(emberColors)
                make(
                    size = 0.003f + depth * 0.008f,
                    color = baseColor.copy(alpha = 0.45f + depth * 0.55f),
                    colorIndex = colorIndex,
                    speed = 0.60f + depth * 1.40f,
                    sway = 0.010f + rnd.nextFloat() * 0.022f,
                    x = clusteredX,
                    seed = depth
                )
            }
        }
        BackgroundEffect.TWINKLE -> List(70) {
            make(
                size = 0.006f + rnd.nextFloat() * 0.010f,
                color = pick(palette + softWhite)
                    .copy(alpha = 0.35f + rnd.nextFloat() * 0.50f),
                speed = 0f,
                sway = 0f
            )
        }
        BackgroundEffect.HEARTS -> List(30) {
            val depth = rnd.nextFloat()
            val (colorIndex, baseColor) = pickIndexed(heartColors)
            make(
                size = 0.010f + depth * 0.011f,
                color = baseColor.copy(alpha = 0.45f + depth * 0.40f),
                colorIndex = colorIndex,
                speed = 0.22f + depth * 0.33f,
                sway = 0.010f + rnd.nextFloat() * 0.018f
            )
        }
        BackgroundEffect.BOKEH -> List(14) {
            val size = 0.070f + rnd.nextFloat() * 0.090f
            val (colorIndex, baseColor) = pickIndexed(palette)
            make(
                size = size,
                color = baseColor.copy(alpha = 0.05f + rnd.nextFloat() * 0.08f),
                colorIndex = colorIndex,
                speed = 0f,
                sway = 0.020f + rnd.nextFloat() * 0.035f
            )
        }
        BackgroundEffect.SHOOTING_STARS -> List(5) {
            make(
                size = 0.010f,
                color = softWhite,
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
            val burstColorIndices = List(bursts) { rnd.nextInt(palette.size) }
            val burstColors = burstColorIndices.map { palette[it] }
            List(bursts * sparksPerBurst) { index ->
                val burst = index / sparksPerBurst
                val spark = index % sparksPerBurst
                make(
                    size = 0.005f + rnd.nextFloat() * 0.004f,
                    color = burstColors[burst],
                    colorIndex = burstColorIndices[burst],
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
            val depth = rnd.nextFloat()
            make(
                size = 0.012f + depth * 0.013f,
                color = softWhite.copy(alpha = 0.35f + depth * 0.33f),
                speed = 0.16f + depth * 0.26f,
                sway = 0.030f + rnd.nextFloat() * 0.040f
            )
        }
        // Drawn by their own engine routines in AmbientBackground.
        BackgroundEffect.CONSTELLATION,
        BackgroundEffect.CIRCUIT,
        BackgroundEffect.AURORA,
        BackgroundEffect.RIPPLE -> emptyList()
    }
}

/** Maps a -1..1 glint value to one of 5 pre-baked sprite phases. */
private fun glintPhaseOf(glint: Float): Int =
    (((glint + 1f) / 2f) * 4.99f).toInt().coerceIn(0, 4)

// Single-entry cache: every live preview (main background + effect pills)
// in the same palette shares one sprite-table build instead of rebaking.
private var sharedSpriteCacheKey: Pair<List<Color>, Color>? = null
private var sharedSpriteCache: ParticleSprites? = null

/** Bakes the sprite tables for the current theme palette (cached). */
private fun buildParticleSprites(palette: List<Color>, softWhite: Color): ParticleSprites {
    val cacheKey = palette to softWhite
    val cached = sharedSpriteCache
    if (cached != null && sharedSpriteCacheKey == cacheKey) return cached
    val built = buildParticleSpritesUncached(palette, softWhite)
    sharedSpriteCacheKey = cacheKey
    sharedSpriteCache = built
    return built
}

private fun buildParticleSpritesUncached(palette: List<Color>, softWhite: Color): ParticleSprites {
    val px = SPRITE_PX
    val confetti = HashMap<Triple<Int, Int, Int>, ImageBitmap>()
    palette.forEachIndexed { ci, base ->
        for (phaseIdx in 0..4) {
            val g = phaseIdx / 4f * 2f - 1f
            val lit = colorMix(base, Color.White, g.coerceAtLeast(0f) * 0.55f)
            val shaded = colorMix(base, Color.Black, (-g).coerceAtLeast(0f) * 0.30f)
            val paint = spritePaint(argbOf(base))
            for (shape in 0..2) {
                confetti[Triple(shape, ci, phaseIdx)] = bakeSprite(px, CONFETTI_RADIUS) { c ->
                    val shader = android.graphics.LinearGradient(
                        0f, -0.6f, 0f, 0.6f,
                        intArrayOf(argbOf(lit), argbOf(base), argbOf(shaded)),
                        floatArrayOf(0f, 0.5f, 1f),
                        android.graphics.Shader.TileMode.CLAMP
                    )
                    paint.shader = shader
                    when (shape) {
                        0 -> c.drawRect(-0.5f, -0.5f, 0.5f, 0.5f, paint)
                        1 -> {
                            val star = android.graphics.Path().apply {
                                moveTo(0f, -0.5f)
                                lineTo(0.11f, -0.11f)
                                lineTo(0.5f, -0.23f)
                                lineTo(0.19f, 0.05f)
                                lineTo(0.29f, 0.45f)
                                lineTo(0f, 0.22f)
                                lineTo(-0.29f, 0.45f)
                                lineTo(-0.19f, 0.05f)
                                lineTo(-0.5f, -0.23f)
                                lineTo(-0.11f, -0.11f)
                                close()
                            }
                            c.drawPath(star, paint)
                        }
                        else -> c.drawCircle(0f, 0f, 0.45f, paint)
                    }
                }
            }
        }
    }
    fun petalSprite(path: android.graphics.Path, base: Color, deepColor: Color): ImageBitmap =
        bakeSprite(px, SHAPE_RADIUS) { c ->
            val shader = android.graphics.LinearGradient(
                0f, -1f, 0f, 1f,
                intArrayOf(
                    argbOf(colorMix(base, Color.White, 0.38f)),
                    argbOf(base),
                    argbOf(deepColor)
                ),
                floatArrayOf(0f, 0.5f, 1f),
                android.graphics.Shader.TileMode.CLAMP
            )
            val paint = android.graphics.Paint().apply {
                this.shader = shader
                this.isAntiAlias = true
            }
            c.drawPath(path, paint)
        }
    fun heartSprite(base: Color): ImageBitmap = bakeSprite(px, HEART_RADIUS) { c ->
        val shader = android.graphics.LinearGradient(
            0f, -0.8f, 0f, 0.9f,
            intArrayOf(
                argbOf(colorMix(base, Color.White, 0.30f)),
                argbOf(base),
                argbOf(colorMix(base, Color(0xFF9F1239), 0.35f))
            ),
            floatArrayOf(0f, 0.5f, 1f),
            android.graphics.Shader.TileMode.CLAMP
        )
        val paint = android.graphics.Paint().apply {
            this.shader = shader
            this.isAntiAlias = true
        }
        val path = android.graphics.Path().apply {
            moveTo(0f, 0.85f)
            cubicTo(-1.05f, 0.10f, -0.65f, -0.85f, 0f, -0.35f)
            cubicTo(0.65f, -0.85f, 1.05f, 0.10f, 0f, 0.85f)
            close()
        }
        c.drawPath(path, paint)
    }
    fun featherSprite(base: Color): ImageBitmap = bakeSprite(px, SHAPE_RADIUS) { c ->
        val shader = android.graphics.LinearGradient(
            0f, -1f, 0f, 1f,
            intArrayOf(
                argbOf(colorMix(base, Color.White, 0.25f)),
                argbOf(base),
                argbOf(base.copy(alpha = base.alpha * 0.5f))
            ),
            floatArrayOf(0f, 0.5f, 1f),
            android.graphics.Shader.TileMode.CLAMP
        )
        val paint = android.graphics.Paint().apply {
            this.shader = shader
            this.isAntiAlias = true
        }
        val path = android.graphics.Path().apply {
            moveTo(0f, -1f)
            quadTo(0.45f, -0.30f, 0f, 1f)
            quadTo(-0.45f, -0.30f, 0f, -1f)
            close()
        }
        c.drawPath(path, paint)
    }
    val sakuraPath = android.graphics.Path().apply {
        moveTo(0f, -0.78f)
        lineTo(0.20f, -1f)
        quadTo(0.88f, -0.30f, 0f, 1f)
        quadTo(-0.85f, -0.30f, 0f, -1f)
        close()
    }
    val petalPath = android.graphics.Path().apply {
        moveTo(0f, -1f)
        quadTo(0.85f, -0.25f, 0f, 1f)
        quadTo(-0.45f, -0.30f, 0f, -1f)
        close()
    }
    val sakuraColors = listOf(Color(0xFFFFBCD9), Color(0xFFFF9EC7), Color(0xFFFFD1E8))
    val leafColors = listOf(
        Color(0xFFFF8C42), Color(0xFFE4572E), Color(0xFFF2B134), Color(0xFFC0392B)
    )
    val heartColors = listOf(Color(0xFFFF6B9D), Color(0xFFFF4757), Color(0xFFFF8FA3))
    return ParticleSprites(
        confetti = confetti,
        sakura = sakuraColors.withIndex().associate { (i, c) ->
            i to petalSprite(sakuraPath, c, colorMix(c, Color(0xFFFF6FA5), 0.45f))
        },
        leaf = leafColors.withIndex().associate { (i, c) ->
            i to petalSprite(petalPath, c, colorMix(c, Color(0xFF7C2D12), 0.40f))
        },
        heart = heartColors.withIndex().associate { (i, c) -> i to heartSprite(c) },
        feather = mapOf(0 to featherSprite(softWhite))
    )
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
    glowScale: Float = 1f,
    batteryPolicy: ParticleBatteryPolicy = ParticleBatteryPolicy.FULL,
    interaction: AmbientInteractionState? = null,
    touchMode: AmbientTouchMode = AmbientTouchMode.GRAB,
    smoothMotion: Boolean = false,
    batteryLevelPercent: Int = 100,
    batteryCharging: Boolean = false,
    celebrationSignal: Int = 0,
    batteryAware: Boolean = true,
    staticFrame: Boolean = false
) {
    if (!enabled || !batteryPolicy.enabled) return
    val safeSizeScale = sizeScale.coerceIn(0.25f, 3f)
    val safeGlowScale = (glowScale * batteryPolicy.glowScale).coerceIn(0f, 2.5f)
    val accent = accentColor()
    val teal = tealColor()
    val purple = purpleColor()
    val gold = goldColor()
    val palette = remember(accent, teal, purple, gold) {
        listOf(teal, purple, accent, gold)
    }
    // Pure white snow/bubbles/feathers disappear on light schemes: tint
    // them gently toward the scheme's accent there, keep white on dark.
    val lightBackground = !isDarkTheme()
    val softWhite = if (lightBackground) colorMix(Color.White, accent, 0.34f) else Color.White
    // Seasonal picks depend on the date; re-read it (at most) once a day so
    // a long-running process does not keep yesterday's effect forever.
    var seasonDay by remember { mutableIntStateOf(-1) }
    LaunchedEffect(Unit) {
        while (true) {
            val now = Calendar.getInstance()
            val today = now.get(Calendar.YEAR) * 372 + now.get(Calendar.DAY_OF_YEAR)
            if (today != seasonDay) seasonDay = today
            val msToMidnight = (24L * 60 * 60 * 1000L -
                (now.get(Calendar.HOUR_OF_DAY) * 3600L +
                    now.get(Calendar.MINUTE) * 60L +
                    now.get(Calendar.SECOND)) * 1000L -
                now.get(Calendar.MILLISECOND)).coerceAtLeast(60_000L)
            kotlinx.coroutines.delay(msToMidnight)
        }
    }
    val calendar = remember(seasonDay) { Calendar.getInstance() }
    val resolved = resolvedBackgroundEffect(
        effect,
        calendar.get(Calendar.MONTH),
        calendar.get(Calendar.DAY_OF_MONTH)
    )
    // Memory-aware throttling (same watchdog policy as scan cancellation):
    // under heap/system pressure the field density halves and the frame
    // cadence floors at 30 fps until pressure clears.
    var memoryThrottled by remember { mutableStateOf(false) }
    val ambientContext = LocalContext.current
    val effectiveDensityScale =
        batteryPolicy.densityScale * if (memoryThrottled) 0.5f else 1f
    // Battery tiers: <=20% drops the AGSL aurora to its CPU fallback;
    // <=10% (battery-aware, unplugged) swaps particles for a breathing
    // gradient until charge recovers. Power-save already returns above.
    val breathingTier = batteryAware && !batteryCharging && batteryLevelPercent <= 10
    val auroraCpuOnly = batteryAware && !batteryCharging && batteryLevelPercent <= 20

    val particles = remember(resolved, palette, softWhite, effectiveDensityScale) {
        val all = buildAmbientParticles(resolved, palette, softWhite)
        val count = (all.size * effectiveDensityScale)
            .toInt().coerceIn(0, all.size)
        all.take(count)
    }
    val localDensity = LocalDensity.current
    val constellationMaxDistPx = with(localDensity) { 92.dp.toPx() }
    val constellationField = remember(resolved, constellationMaxDistPx, effectiveDensityScale) {
        if (resolved == BackgroundEffect.CONSTELLATION) {
            val count = (86f * effectiveDensityScale).toInt().coerceIn(12, 120)
            ConstellationField(count = count, maxDist = constellationMaxDistPx)
        } else {
            null
        }
    }
    val circuitField = remember(resolved, effectiveDensityScale) {
        if (resolved == BackgroundEffect.CIRCUIT) {
            val tokens = (28f * effectiveDensityScale).toInt().coerceIn(4, 48)
            CircuitField(tokenCount = tokens)
        } else {
            null
        }
    }
    val circuitPaint = remember(resolved) {
        if (resolved == BackgroundEffect.CIRCUIT) {
            android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply {
                typeface = android.graphics.Typeface.MONOSPACE
                textAlign = android.graphics.Paint.Align.CENTER
            }
        } else {
            null
        }
    }
    val sparks = remember { SparkBurst() }
    val runtime = remember { AmbientRuntime() }
    val auroraRenderer = remember(resolved) {
        if (resolved == BackgroundEffect.AURORA) AuroraMeshRenderer() else null
    }
    var lastCelebrationSignal by remember { mutableIntStateOf(celebrationSignal) }
    LaunchedEffect(celebrationSignal) {
        if (celebrationSignal != lastCelebrationSignal) {
            lastCelebrationSignal = celebrationSignal
            if (celebrationSignal > 0) {
                sparks.spawnCelebration()
                runtime.ripples.spawn(0.5f, 0.42f)
            }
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
    val petalPath = remember {
        Path().apply {
            moveTo(0f, -1f)
            quadraticTo(0.85f, -0.25f, 0f, 1f)
            quadraticTo(-0.85f, -0.25f, 0f, -1f)
            close()
        }
    }
    val sakuraPath = remember {
        // Petal with the characteristic notch split at the tip.
        Path().apply {
            moveTo(0f, -0.78f)
            lineTo(0.20f, -1f)
            quadraticTo(0.88f, -0.30f, 0f, 1f)
            quadraticTo(-0.88f, -0.30f, -0.20f, -1f)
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
    // Honor the system "Remove animations" setting (shared gate).
    val animationsEnabled = rememberMotionEnabled()
    // Pause the clock unless the lifecycle is RESUMED, the window is
    // focused, and "Remove animations" is off. Holding the last elapsed
    // time (rather than resetting to zero) keeps poses continuous when a
    // dialog opens or the app is briefly backgrounded.
    val lifecycleOwner = LocalLifecycleOwner.current
    var lifecycleResumed by remember(lifecycleOwner) {
        mutableStateOf(
            lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)
        )
    }
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            lifecycleResumed = when (event) {
                Lifecycle.Event.ON_RESUME -> true
                Lifecycle.Event.ON_PAUSE -> false
                else -> lifecycleResumed
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    val windowFocused = LocalWindowInfo.current.isWindowFocused
    val loopActive = animationsEnabled && windowFocused && lifecycleResumed && !staticFrame

    // Monotonic elapsed animation time from withFrameNanos, quantized to
    // the adaptive cadence (30 fps on low battery, 60 fps normally, 120 Hz
    // when charging or "Smooth motion" is on). Only the Canvas reads this
    // state, so advancing it invalidates draw without recomposing the
    // whole composable on every frame.
    // Static previews (Settings effect tiles) freeze at a fixed pose
    // instead of running a live loop per tile.
    val elapsedNanos = remember(staticFrame) {
        mutableLongStateOf(if (staticFrame) 2_500_000_000L else 0L)
    }
    val frameIntervalNanos = ambientFrameIntervalNanos(
        levelPercent = batteryLevelPercent,
        charging = batteryCharging,
        smoothMotion = smoothMotion,
        batteryAware = batteryAware
    )
    val effectiveFrameIntervalNanos = if (memoryThrottled) {
        maxOf(frameIntervalNanos, AMBIENT_FRAME_30_NANOS)
    } else {
        frameIntervalNanos
    }
    LaunchedEffect(loopActive, effectiveFrameIntervalNanos) {
        if (!loopActive) return@LaunchedEffect
        val stepNanos = effectiveFrameIntervalNanos
        var pending = 0L
        var prevFrame = 0L
        var stepsSinceMemoryCheck = 0
        // withFrameNanos fires once per call, so loop for the whole active
        // period; cancelling this effect (paused/backgrounded) stops it.
        while (true) {
            withFrameNanos { frameNanos ->
                if (prevFrame != 0L) {
                    pending += (frameNanos - prevFrame).coerceIn(0L, 50_000_000L)
                }
                prevFrame = frameNanos
                val steps = pending / stepNanos
                if (steps > 0L) {
                    pending -= steps * stepNanos
                    elapsedNanos.longValue += steps * stepNanos
                    stepsSinceMemoryCheck++
                    if (stepsSinceMemoryCheck >= 90) {
                        stepsSinceMemoryCheck = 0
                        val runtimeMem = Runtime.getRuntime()
                        val usedHeap = runtimeMem.totalMemory() - runtimeMem.freeMemory()
                        val availableMem = try {
                            val am = ambientContext.getSystemService(ActivityManager::class.java)
                            if (am == null) {
                                Long.MAX_VALUE
                            } else {
                                ActivityManager.MemoryInfo().also { am.getMemoryInfo(it) }.availMem
                            }
                        } catch (_: Throwable) {
                            Long.MAX_VALUE
                        }
                        val pressure = MemoryWatchdogLogic.shouldStop(
                            usedHeap, runtimeMem.maxMemory(), availableMem
                        )
                        if (pressure != memoryThrottled) memoryThrottled = pressure
                    }
                }
            }
        }
    }

    // Sprite tables keyed by palette color index: rebuilt only when the
    // palette/theme changes, never per frame.
    val sprites = remember(palette, softWhite) { buildParticleSprites(palette, softWhite) }
    // White glow/bokeh sprites baked once; tinted per particle at draw time.
    // (Palette indices ride on AmbientParticle.colorIndex — no per-frame
    // palette rescans.)
    val glowSprite = remember { bakeGlowSprite() }
    val bokehSprite = remember { bakeBokehSprite() }

    Canvas(modifier.clearAndSetSemantics {}) {
        val w = size.width
        val h = size.height
        if (w <= 0f || h <= 0f) return@Canvas
        val minSide = size.minDimension
        // Elapsed animation time in 16-second cycles: monotonic (no restart
        // jump) and identical speed units to the previous 16 s phase.
        val phase = elapsedNanos.longValue / 16_000_000_000f
        val cycle = phase.toDouble() * 2.0 * PI
        val nowNs = elapsedNanos.longValue
        val timeSeconds = nowNs / 1_000_000_000f
        val firstFrame = !runtime.started
        val frameDt = if (firstFrame) {
            0f
        } else {
            ((nowNs - runtime.lastElapsedNanos) / 1_000_000_000f).coerceIn(0f, 0.05f)
        }
        runtime.started = true
        runtime.lastElapsedNanos = nowNs
        // Treat any past taps as already handled on the first frame so a
        // recreated canvas never replays an old burst.
        if (firstFrame) runtime.handledBurstSeq = interaction?.burstSeq ?: 0
        // Tap bursts: pointer-up increments burstSeq; spawn it once here.
        if (interaction != null && interaction.burstSeq != runtime.handledBurstSeq) {
            runtime.handledBurstSeq = interaction.burstSeq
            sparks.spawnBurst(
                (interaction.burstX / w).coerceIn(0f, 1f),
                (interaction.burstY / h).coerceIn(0f, 1f)
            )
            runtime.ripples.spawn(
                (interaction.burstX / w).coerceIn(0f, 1f),
                (interaction.burstY / h).coerceIn(0f, 1f)
            )
        }
        sparks.step(frameDt)
        runtime.ripples.step(frameDt)

        // Critically-low-battery tier: breathing gradient only (plus any
        // user-triggered sparks/ripples), no per-particle field work.
        if (breathingTier) {
            drawBreathingGlow(timeSeconds, palette, glowSprite, safeGlowScale)
            if (sparks.active > 0) {
                drawSparkBurst(sparks, palette, glowSprite, safeSizeScale, safeGlowScale)
            }
            if (runtime.ripples.active > 0) {
                drawRipples(runtime.ripples, palette, glowSprite, safeGlowScale)
            }
            return@Canvas
        }

        /** Draws a baked [-radius, radius] sprite at its intended local size. */
        fun drawSprite(sprite: ImageBitmap, radius: Float, alpha: Float) {
            withTransform({ scale(spriteLocalScale(radius), pivot = Offset.Zero) }) {
                drawImage(
                    sprite,
                    topLeft = Offset(-SPRITE_PX / 2f, -SPRITE_PX / 2f),
                    alpha = alpha.coerceIn(0f, 1f)
                )
            }
        }
        // Slow global wind gust shared by the falling effects.
        val wind = sin(cycle * 0.5).toFloat()

        // Soft gaussian-style disc from the pre-baked white glow sprite,
        // tinted per particle. The sprite's alpha profile already encodes
        // the falloff (peak * stops), and SrcIn tint multiplies it by the
        // tint colour's alpha — so the result matches the old per-call
        // radial-gradient brush with zero brush/array allocations.
        fun softCircle(center: Offset, radius: Float, color: Color) {
            drawGlowSprite(glowSprite, center, radius, color)
        }

        when (resolved) {
            BackgroundEffect.CONSTELLATION -> {
                val field = constellationField
                if (field != null) {
                    drawConstellation(
                        field = field,
                        runtime = runtime,
                        dt = frameDt,
                        timeSeconds = timeSeconds,
                        touchMode = touchMode,
                        interaction = interaction,
                        palette = palette,
                        glowSprite = glowSprite,
                        sizeScale = safeSizeScale,
                        glowScale = safeGlowScale
                    )
                }
            }
            BackgroundEffect.CIRCUIT -> {
                val field = circuitField
                val paint = circuitPaint
                if (field != null && paint != null) {
                    drawCircuitPulse(
                        field = field,
                        cycle = phase,
                        palette = palette,
                        textPaint = paint,
                        sizeScale = safeSizeScale
                    )
                }
            }
            BackgroundEffect.AURORA -> {
                val drew = !auroraCpuOnly &&
                    auroraRenderer?.draw(this, timeSeconds, safeGlowScale, palette) == true
                if (!drew) {
                    drawAuroraFallback(timeSeconds, safeGlowScale, palette, glowSprite)
                }
            }
            else -> Unit
        }

        for (p in particles) {
            val t = cycle + p.phase * 2.0 * PI
            val s = p.size * minSide * safeSizeScale
            when (resolved) {
                BackgroundEffect.CONFETTI, BackgroundEffect.SEASONAL -> {
                    val cx = (p.x + sin(t).toFloat() * p.sway) * w
                    val yy = fract01(p.y + phase * p.speed)
                    val angle = p.baseAngle + fract01(phase * p.spin) * 360f
                    // Foil glint: brightness swings as the piece turns.
                    val glint = sin(t * 2.2 + p.phase * 20.0).toFloat()
                    val sprite = sprites.confetti[
                        Triple(p.shape, p.colorIndex, glintPhaseOf(glint))
                    ]
                    if (sprite != null) {
                        withTransform({
                            translate(cx, yy * h)
                            rotate(angle, pivot = Offset.Zero)
                            scale(s, s, pivot = Offset.Zero)
                        }) {
                            drawSprite(sprite, CONFETTI_RADIUS, p.color.alpha)
                        }
                    }
                }
                BackgroundEffect.SNOW -> {
                    val yy = fract01(p.y + phase * p.speed)
                    val cx = (p.x + sin(t).toFloat() * p.sway +
                        wind * 0.012f * p.seed) * w
                    val center = Offset(cx, yy * h)
                    val twinkle = 0.80f + 0.20f * sin(t * 3.0).toFloat()
                    softCircle(
                        center,
                        s * 0.95f,
                        softWhite.copy(alpha = p.color.alpha * twinkle * 0.8f)
                    )
                    // Near flakes catch a sparkle glint.
                    if (p.seed > 0.72f) {
                        val ga = (p.color.alpha *
                            (0.5f + 0.5f * sin(t * 5.0).toFloat().coerceAtLeast(0f)) * 0.7f)
                            .coerceIn(0f, 1f)
                        val gl = s * 1.6f
                        drawLine(
                            softWhite.copy(alpha = ga),
                            start = Offset(center.x - gl, center.y),
                            end = Offset(center.x + gl, center.y),
                            strokeWidth = 1.1f, cap = StrokeCap.Round
                        )
                        drawLine(
                            softWhite.copy(alpha = ga),
                            start = Offset(center.x, center.y - gl),
                            end = Offset(center.x, center.y + gl),
                            strokeWidth = 1.1f, cap = StrokeCap.Round
                        )
                    }
                }
                BackgroundEffect.RAIN -> {
                    val slant = 0.34f + wind * 0.10f
                    val yy = fract01(p.y + phase * p.speed)
                    val cx = fract01(p.x - yy * slant) * w
                    val depth = 0.45f + 0.55f * p.seed
                    val len = (0.030f + p.seed * 0.038f) * h * safeSizeScale
                    val dx = len * slant
                    val cy = yy * h
                    val top = Offset(cx - dx / 2f, cy - len / 2f)
                    val bot = Offset(cx + dx / 2f, cy + len / 2f)
                    val mid = Offset((top.x + bot.x) / 2f, (top.y + bot.y) / 2f)
                    val width = (1.1f * depth * safeSizeScale).coerceAtLeast(0.7f)
                    // Wide faint pass, core pass, bright head segment: a fake
                    // gradient streak without per-drop shaders.
                    drawLine(
                        p.color.copy(alpha = p.color.alpha * 0.35f * depth),
                        start = top, end = bot,
                        strokeWidth = width * 2.4f, cap = StrokeCap.Round
                    )
                    drawLine(
                        p.color.copy(alpha = p.color.alpha * 0.75f * depth),
                        start = top, end = bot,
                        strokeWidth = width, cap = StrokeCap.Round
                    )
                    drawLine(
                        colorMix(p.color, Color.White, 0.5f)
                            .copy(alpha = (p.color.alpha * depth).coerceAtMost(1f)),
                        start = mid, end = bot,
                        strokeWidth = width, cap = StrokeCap.Round
                    )
                }
                BackgroundEffect.SAKURA, BackgroundEffect.LEAVES -> {
                    val isSakura = resolved == BackgroundEffect.SAKURA
                    val yy = fract01(p.y + phase * p.speed)
                    val flutter = if (isSakura) 1.7 else 1.3
                    val cx = (p.x + sin(t * flutter).toFloat() * p.sway * 1.6f +
                        wind * 0.010f) * w
                    val spinFactor = if (isSakura) 0.5f else 1.2f
                    val angle = p.baseAngle + phase * 360f * p.spin * spinFactor +
                        sin(t * 2.0).toFloat() * 35f
                    // Tumble foreshortening: the piece flips edge-on as it falls.
                    val flip = abs(cos(t * flutter + p.phase * 6.28318)).toFloat()
                        .coerceAtLeast(0.18f)
                    val deep = if (isSakura) {
                        colorMix(p.color, Color(0xFFFF6FA5), 0.45f)
                    } else {
                        colorMix(p.color, Color(0xFF7C2D12), 0.40f)
                    }
                    val sprite = if (isSakura) {
                        sprites.sakura[p.colorIndex]
                    } else {
                        sprites.leaf[p.colorIndex]
                    }
                    withTransform({
                        translate(cx, yy * h)
                        rotate(angle, pivot = Offset.Zero)
                        scale(s * flip, s, pivot = Offset.Zero)
                    }) {
                        if (sprite != null) {
                            drawSprite(sprite, SHAPE_RADIUS, p.color.alpha)
                        } else {
                            drawPath(if (isSakura) sakuraPath else petalPath, deep)
                        }
                        drawLine(
                            deep.copy(alpha = p.color.alpha * 0.65f),
                            start = Offset(0f, -0.85f),
                            end = Offset(0f, 0.95f),
                            strokeWidth = 0.07f,
                            cap = StrokeCap.Round
                        )
                    }
                }
                BackgroundEffect.HEARTS -> {
                    val yy = fract01(p.y + phase * p.speed)
                    val cx = (p.x + sin(t * 1.5).toFloat() * p.sway) * w
                    val angle = sin(t * 1.5).toFloat() * 18f
                    val sprite = sprites.heart[p.colorIndex]
                    withTransform({
                        translate(cx, yy * h)
                        rotate(angle, pivot = Offset.Zero)
                        scale(s, s, pivot = Offset.Zero)
                    }) {
                        withTransform({ translate(0f, 0.10f) }) {
                            drawPath(
                                heartPath,
                                Color.Black.copy(alpha = p.color.alpha * 0.18f)
                            )
                        }
                        if (sprite != null) {
                            drawSprite(sprite, HEART_RADIUS, p.color.alpha)
                        } else {
                            drawPath(heartPath, p.color)
                        }
                        drawOval(
                            Color.White.copy(alpha = p.color.alpha * 0.35f),
                            topLeft = Offset(-0.52f, -0.52f),
                            size = Size(0.34f, 0.22f)
                        )
                    }
                }
                BackgroundEffect.FEATHERS -> {
                    val yy = fract01(p.y + phase * p.speed)
                    val cx = (p.x + sin(t * 0.9).toFloat() * p.sway +
                        wind * 0.014f) * w
                    val angle = sin(t * 1.2).toFloat() * 30f
                    val flip = abs(cos(t * 0.9 + p.phase * 6.28318)).toFloat()
                        .coerceAtLeast(0.25f)
                    val sprite = sprites.feather[0]
                    withTransform({
                        translate(cx, yy * h)
                        rotate(angle, pivot = Offset.Zero)
                        scale(s * flip, s, pivot = Offset.Zero)
                    }) {
                        if (sprite != null) {
                            drawSprite(sprite, SHAPE_RADIUS, p.color.alpha)
                        } else {
                            drawPath(featherPath, p.color)
                        }
                        // Barbs fanning from the stem.
                        for (by in featherBarbOffsets) {
                            drawLine(
                                p.color.copy(alpha = p.color.alpha * 0.35f),
                                start = Offset(0f, by),
                                end = Offset(0.34f * (1f - abs(by) * 0.5f), by - 0.17f),
                                strokeWidth = 0.045f,
                                cap = StrokeCap.Round
                            )
                        }
                        drawLine(
                            colorMix(p.color, Color(0xFF8D8D8D), 0.55f)
                                .copy(alpha = p.color.alpha * 0.8f),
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
                    val center = Offset(cx, cy)
                    val pulse = ((sin(t * 2.2 + p.phase * 6.28318).toFloat() + 1f) / 2f) *
                        (0.65f + 0.35f * sin(t * 5.1 + p.phase * 31.0).toFloat()
                            .coerceAtLeast(0f))
                    val halo = colorMix(p.color, Color(0xFFB2FF59), 0.45f)
                    softCircle(
                        center,
                        s * 3.2f * (0.7f + 0.3f * pulse),
                        halo.copy(
                            alpha = (pulse * 0.40f * safeGlowScale).coerceIn(0f, 1f)
                        )
                    )
                    // Tiny dark body speck above the glowing abdomen.
                    drawCircle(
                        Color(0xFF263238).copy(alpha = 0.35f),
                        radius = s * 0.38f,
                        center = Offset(cx - s * 0.3f, cy - s * 0.35f)
                    )
                    softCircle(
                        center,
                        s * 1.1f,
                        Color(0xFFFFFDE7).copy(
                            alpha = (0.25f + 0.75f * pulse).coerceIn(0f, 1f)
                        )
                    )
                }
                BackgroundEffect.BUBBLES -> {
                    val yy = 1f - fract01(p.y + phase * p.speed)
                    val cx = (p.x + sin(t).toFloat() * p.sway) * w
                    val cy = yy * h
                    val center = Offset(cx, cy)
                    val depth = 0.4f + 0.6f * p.seed
                    softCircle(
                        center, s,
                        p.color.copy(alpha = p.color.alpha * 0.30f * depth)
                    )
                    drawCircle(
                        colorMix(p.color, Color(0xFFA5F3FC), 0.35f)
                            .copy(alpha = p.color.alpha * (0.35f + 0.45f * depth)),
                        radius = s,
                        center = center,
                        style = Stroke(width = (s * 0.055f).coerceAtLeast(1f))
                    )
                    // Specular highlight (layered soft disc) + bounce arc.
                    val spec = Offset(cx - s * 0.34f, cy - s * 0.36f)
                    softCircle(
                        spec, s * 0.30f,
                        softWhite.copy(alpha = 0.28f + 0.40f * depth)
                    )
                    softCircle(
                        spec, s * 0.15f,
                        softWhite.copy(alpha = 0.35f + 0.45f * depth)
                    )
                    drawArc(
                        softWhite.copy(alpha = 0.14f * depth),
                        startAngle = 25f, sweepAngle = 70f, useCenter = false,
                        topLeft = Offset(cx - s * 0.72f, cy - s * 0.72f),
                        size = Size(s * 1.44f, s * 1.44f),
                        style = Stroke(
                            width = (s * 0.07f).coerceAtLeast(1f),
                            cap = StrokeCap.Round
                        )
                    )
                }
                BackgroundEffect.EMBERS -> {
                    // Glowing spark streaks: soft halo,
                    // tapered trail behind the rising head, bright core.
                    val yy = 1f - fract01(p.y + phase * p.speed)
                    val cx = (p.x + sin(t * 2.0 + p.seed * 10.0).toFloat() * p.sway * 1.8f) * w
                    val cy = yy * h
                    val flicker = (0.55f + 0.45f *
                        sin(t * 7.0 + p.phase * 20.0).toFloat() *
                        sin(t * 3.1).toFloat() +
                        0.12f * sin(t * 13.0 + p.seed * 40.0).toFloat())
                        .coerceIn(0.15f, 1f)
                    val head = Offset(cx, cy)
                    val trailLen = (0.018f + p.seed * 0.030f) * h *
                        safeSizeScale * (0.7f + 0.3f * flicker)
                    val dirx = if (p.seed > 0.5f) 0.22f else -0.16f
                    val trail = Offset(cx + trailLen * dirx, cy + trailLen)
                    val mid = Offset((trail.x + head.x) / 2f, (trail.y + head.y) / 2f)
                    val core = if (p.seed > 0.55f) Color(0xFFFFE082) else p.color
                    softCircle(
                        head, s * 3.1f,
                        p.color.copy(
                            alpha = (p.color.alpha * flicker * 0.30f * safeGlowScale)
                                .coerceIn(0f, 1f)
                        )
                    )
                    softCircle(
                        head, s * 1.6f,
                        p.color.copy(
                            alpha = (p.color.alpha * flicker * 0.45f * safeGlowScale)
                                .coerceIn(0f, 1f)
                        )
                    )
                    // Tapered trail: faint tail to bright head segment.
                    drawLine(
                        p.color.copy(alpha = p.color.alpha * flicker * 0.22f),
                        start = trail, end = mid,
                        strokeWidth = (s * 0.30f).coerceAtLeast(1f),
                        cap = StrokeCap.Round
                    )
                    drawLine(
                        p.color.copy(alpha = p.color.alpha * flicker * 0.55f),
                        start = mid, end = head,
                        strokeWidth = (s * 0.42f).coerceAtLeast(1.2f),
                        cap = StrokeCap.Round
                    )
                    drawLine(
                        core.copy(alpha = flicker * 0.95f),
                        start = Offset((mid.x + head.x) / 2f, (mid.y + head.y) / 2f),
                        end = head,
                        strokeWidth = (s * 0.20f).coerceAtLeast(0.8f),
                        cap = StrokeCap.Round
                    )
                    softCircle(
                        head, s * 0.85f,
                        core.copy(alpha = flicker * 0.9f)
                    )
                }
                BackgroundEffect.TWINKLE -> {
                    val px = p.x * w
                    val py = p.y * h
                    val raw = (sin(t * 2.5 + p.phase * 6.28318).toFloat() + 1f) / 2f
                    val pulse = raw * raw * (3f - 2f * raw)
                    softCircle(
                        Offset(px, py), s * 1.7f,
                        p.color.copy(
                            alpha = (p.color.alpha * pulse * 0.35f * safeGlowScale)
                                .coerceIn(0f, 1f)
                        )
                    )
                    val scale = s * (0.45f + 0.55f * pulse)
                    withTransform({
                        translate(px, py)
                        rotate(p.baseAngle, pivot = Offset.Zero)
                        scale(scale, scale, pivot = Offset.Zero)
                    }) {
                        drawPath(
                            unitStar,
                            p.color.copy(alpha = p.color.alpha * (0.25f + 0.75f * pulse))
                        )
                    }
                    val fl = s * 2.1f * (0.4f + 0.6f * pulse) * safeSizeScale
                    val fa = (p.color.alpha * pulse * 0.55f).coerceIn(0f, 1f)
                    drawLine(
                        p.color.copy(alpha = fa),
                        start = Offset(px - fl, py), end = Offset(px + fl, py),
                        strokeWidth = 1.1f, cap = StrokeCap.Round
                    )
                    drawLine(
                        p.color.copy(alpha = fa),
                        start = Offset(px, py - fl), end = Offset(px, py + fl),
                        strokeWidth = 1.1f, cap = StrokeCap.Round
                    )
                    softCircle(
                        Offset(px, py), s * 0.4f,
                        softWhite.copy(alpha = pulse * 0.9f)
                    )
                }
                BackgroundEffect.BOKEH -> {
                    val cx = (p.x + sin(t * 0.5).toFloat() * p.sway) * w
                    val cy = (p.y + cos(t * 0.4).toFloat() * p.sway) * h
                    val center = Offset(cx, cy)
                    val pulse = 0.8f + 0.2f * sin(t + p.phase * 6.28318).toFloat()
                    // Baked bokeh profile sprite, tinted toward white like
                    // the old per-frame brush's rim stop.
                    withTransform({
                        scale(
                            scaleX = spriteLocalScale(s),
                            scaleY = spriteLocalScale(s),
                            pivot = Offset(cx - s, cy - s)
                        )
                    }) {
                        drawImage(
                            image = bokehSprite,
                            topLeft = Offset(cx - s, cy - s),
                            colorFilter = ColorFilter.tint(
                                colorMix(p.color, Color.White, 0.15f)
                                    .copy(alpha = p.color.alpha * pulse)
                            ),
                            blendMode = BlendMode.Plus
                        )
                    }
                    softCircle(
                        center, s * 0.35f,
                        colorMix(p.color, Color.White, 0.4f).copy(
                            alpha = p.color.alpha * 0.5f * pulse
                        )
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
                        val tail = Offset(
                            headX + tailLen * 0.88f,
                            headY - tailLen * 0.47f
                        )
                        val brush = Brush.linearGradient(
                            colors = listOf(
                                softWhite.copy(alpha = 0f),
                                softWhite.copy(alpha = 0.45f * fade),
                                softWhite.copy(alpha = 0.95f * fade)
                            ),
                            start = tail,
                            end = head
                        )
                        drawLine(
                            brush, start = tail, end = head,
                            strokeWidth = 6f * safeSizeScale,
                            cap = StrokeCap.Round, alpha = 0.35f
                        )
                        drawLine(
                            brush, start = tail, end = head,
                            strokeWidth = 2.2f * safeSizeScale,
                            cap = StrokeCap.Round
                        )
                        softCircle(
                            head, (3f + 3f * fade) * safeSizeScale,
                            softWhite.copy(alpha = fade)
                        )
                        val starScale = (4f + 4f * fade) * safeSizeScale
                        withTransform({
                            translate(headX, headY)
                            scale(starScale, starScale, pivot = Offset.Zero)
                        }) {
                            drawPath(
                                unitStar,
                                softWhite.copy(alpha = fade * 0.9f)
                            )
                        }
                    }
                }
                BackgroundEffect.FIREWORKS -> {
                    val local = fract01(phase * 3f + p.phase)
                    val radians = p.baseAngle * PI / 180.0
                    val maxDist = (0.10f + p.seed * 0.14f) * minSide
                    val dist = local * maxDist
                    val droop = local * local * 0.06f * h
                    val burstCenter = Offset(p.x * w, p.y * h)
                    val cx = p.x * w + cos(radians).toFloat() * dist
                    val cy = p.y * h + sin(radians).toFloat() * dist + droop
                    val headPos = Offset(cx, cy)
                    val prevPos = Offset(
                        p.x * w + cos(radians).toFloat() * dist * 0.92f,
                        p.y * h + sin(radians).toFloat() * dist * 0.92f + droop
                    )
                    val midPos = Offset(
                        (prevPos.x + headPos.x) / 2f,
                        (prevPos.y + headPos.y) / 2f
                    )
                    var fade = (1f - local).coerceIn(0f, 1f)
                    if (local > 0.78f) {
                        fade *= 0.6f + 0.4f * sin(t * 28.0 + p.phase * 40.0).toFloat()
                    }
                    if (local < 0.10f) {
                        softCircle(
                            burstCenter, maxDist * 0.4f,
                            p.color.copy(
                                alpha = ((0.10f - local) * 1.5f * safeGlowScale)
                                    .coerceIn(0f, 1f)
                            )
                        )
                    }
                    val headCol = colorMix(p.color, Color.White, (1f - local) * 0.35f)
                    drawLine(
                        p.color.copy(alpha = p.color.alpha * fade * 0.35f),
                        start = prevPos, end = midPos,
                        strokeWidth = 2.4f * safeSizeScale,
                        cap = StrokeCap.Round
                    )
                    drawLine(
                        headCol.copy(alpha = p.color.alpha * fade),
                        start = midPos, end = headPos,
                        strokeWidth = 1.5f * safeSizeScale,
                        cap = StrokeCap.Round
                    )
                    softCircle(
                        headPos, s * 1.8f,
                        headCol.copy(
                            alpha = (p.color.alpha * fade * 0.5f * safeGlowScale)
                                .coerceIn(0f, 1f)
                        )
                    )
                }
                BackgroundEffect.CONSTELLATION,
                BackgroundEffect.CIRCUIT,
                BackgroundEffect.AURORA,
                BackgroundEffect.RIPPLE -> Unit
            }
        }
        if (sparks.active > 0) {
            drawSparkBurst(sparks, palette, glowSprite, safeSizeScale, safeGlowScale)
        }
        if (runtime.ripples.active > 0) {
            drawRipples(runtime.ripples, palette, glowSprite, safeGlowScale)
        }
    }
}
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
