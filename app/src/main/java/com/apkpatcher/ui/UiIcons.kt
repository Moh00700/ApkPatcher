package com.apkpatcher.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.res.painterResource
import com.apkpatcher.R
import androidx.compose.ui.unit.dp
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

/**
 * Small hand-drawn stroke icons (no icon-font dependency). Coordinates are
 * fractions of the canvas size so they scale cleanly.
 */

internal fun DrawScope.stroke(widthFraction: Float = 0.09f): Stroke =
    Stroke(
        width = size.minDimension * widthFraction,
        cap = StrokeCap.Round,
        join = StrokeJoin.Round
    )

internal fun DrawScope.fx(fraction: Float) = size.width * fraction
internal fun DrawScope.fy(fraction: Float) = size.height * fraction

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

