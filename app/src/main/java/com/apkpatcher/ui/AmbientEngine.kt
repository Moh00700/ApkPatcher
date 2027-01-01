package com.apkpatcher.ui

import androidx.annotation.RequiresApi
import android.graphics.Paint as AndroidPaint
import android.graphics.RuntimeShader
import android.graphics.Typeface
import android.os.Build
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.PointerId
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.unit.dp
import com.apkpatcher.ui.particles.CircuitField
import com.apkpatcher.ui.particles.RipplePool
import com.apkpatcher.ui.particles.ConstellationField
import com.apkpatcher.ui.particles.SparkBurst
import kotlin.math.cos
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Native particles.js / tsParticles-style engine helpers:
 *  - cached additive glow sprite (no per-frame radial-gradient Brush),
 *  - constellation network (grid-hashed links + touch tethers/repulse),
 *  - spark bursts for taps and the "patch complete" celebration,
 *  - hex/circuit pulse token layout drawing,
 *  - AGSL Aurora Mesh on Android 13+ with an additive-blob fallback,
 *  - adaptive refresh-rate stepping.
 */

/** Frame interval when ambient motion is capped at ~30 fps (low battery). */
const val AMBIENT_FRAME_30_NANOS = 33_333_333L
/** Frame interval for the normal 60 fps ambient cadence. */
const val AMBIENT_FRAME_60_NANOS = 16_666_667L
/** Frame interval that unlocks 120 Hz panels when charging / "Smooth motion". */
const val AMBIENT_FRAME_120_NANOS = 8_333_333L

/**
 * Adaptive ambient refresh policy: keep ~30 fps on battery below 35%
 * (only when battery-aware particles are on), 60 fps otherwise, and
 * unlock the display's 120 Hz cadence while charging or when the user
 * enables "Smooth motion" — except below 20% on battery with the
 * battery-aware policy on, where 120 Hz is not unlocked.
 */
fun ambientFrameIntervalNanos(
    levelPercent: Int,
    charging: Boolean,
    smoothMotion: Boolean,
    batteryAware: Boolean = true
): Long = when {
    charging -> AMBIENT_FRAME_120_NANOS
    smoothMotion && !(batteryAware && levelPercent < 20) -> AMBIENT_FRAME_120_NANOS
    batteryAware && levelPercent < 35 -> AMBIENT_FRAME_30_NANOS
    else -> AMBIENT_FRAME_60_NANOS
}

/**
 * Shared, non-consuming touch observation state. Pointer events are read
 * on [PointerEventPass.Initial] without consuming them so buttons and
 * scroll containers keep working normally.
 */
@Stable
class AmbientInteractionState {
    /** True while a finger is down on the root surface. */
    var active by mutableStateOf(false)
        private set
    /** Current touch position in root-local pixels. */
    var x by mutableFloatStateOf(0f)
        private set
    var y by mutableFloatStateOf(0f)
        private set
    /** Incremented on each quick tap; the engine spawns one spark burst. */
    var burstSeq by mutableIntStateOf(0)
        private set
    var burstX by mutableFloatStateOf(0f)
        private set
    var burstY by mutableFloatStateOf(0f)
        private set

    private var pointerId: PointerId? = null
    private var downX = 0f
    private var downY = 0f
    private var downTimeMs = 0L

    internal val trackedPointer: PointerId?
        get() = if (active) pointerId else null

    internal fun onPointer(
        id: PointerId,
        px: Float,
        py: Float,
        pressed: Boolean,
        timeMs: Long,
        tapSlopPx: Float = TAP_SLOP_PX
    ) {
        if (pressed) {
            if (!active) {
                active = true
                pointerId = id
                downX = px
                downY = py
                downTimeMs = timeMs
            }
            if (id == pointerId) {
                x = px
                y = py
            }
        } else if (active && id == pointerId) {
            x = px
            y = py
            val dx = px - downX
            val dy = py - downY
            val isTap = timeMs - downTimeMs <= TAP_MAX_MS &&
                dx * dx + dy * dy <= tapSlopPx * tapSlopPx
            active = false
            pointerId = null
            if (isTap) {
                burstX = px
                burstY = py
                burstSeq++
            }
        }
    }

    private companion object {
        const val TAP_MAX_MS = 350L
        const val TAP_SLOP_PX = 48f // fallback; caller passes density-scaled dp value
    }
}

@Composable
fun rememberAmbientInteractionState(): AmbientInteractionState =
    remember { AmbientInteractionState() }

/**
 * Non-consuming pointer observer for the root Box. Uses the Initial
 * pass and never calls consume(), so buttons/scrolls still receive the
 * same touch.
 */
fun Modifier.ambientTouchInput(state: AmbientInteractionState): Modifier =
    pointerInput(state) {
        val tapSlopPx = 48.dp.toPx()
        awaitPointerEventScope {
            while (true) {
                val event = awaitPointerEvent(PointerEventPass.Initial)
                val tracked = state.trackedPointer
                if (tracked != null) {
                    val change = event.changes.firstOrNull { it.id == tracked }
                    if (change != null) {
                        state.onPointer(
                            id = tracked,
                            px = change.position.x,
                            py = change.position.y,
                            pressed = change.pressed,
                            timeMs = change.uptimeMillis,
                            tapSlopPx = tapSlopPx
                        )
                        // Multi-touch: if the tracked finger lifted while
                        // another finger is still down, adopt it so grab/
                        // repulse tracking does not drop until next touch.
                        if (state.trackedPointer == null) {
                            val other = event.changes.firstOrNull {
                                it.pressed && it.id != tracked
                            }
                            if (other != null) {
                                state.onPointer(
                                    id = other.id,
                                    px = other.position.x,
                                    py = other.position.y,
                                    pressed = true,
                                    timeMs = other.uptimeMillis,
                                    tapSlopPx = tapSlopPx
                                )
                            }
                        }
                    }
                } else {
                    val down = event.changes.firstOrNull { it.pressed }
                    if (down != null) {
                        state.onPointer(
                            id = down.id,
                            px = down.position.x,
                            py = down.position.y,
                            pressed = true,
                            timeMs = down.uptimeMillis,
                            tapSlopPx = tapSlopPx
                        )
                    }
                }
            }
        }
    }

/** Per-composition mutable buffers reused across frames (no per-frame allocs). */
internal class AmbientRuntime {
    var started = false
    var lastElapsedNanos = 0L
    var handledBurstSeq = 0
    val links = FloatArray(3 * 1024)
    val nearest = IntArray(8)
    val ripples = RipplePool()
}

private fun argbInt(color: Color): Int = android.graphics.Color.argb(
    (color.alpha * 255f).toInt().coerceIn(0, 255),
    (color.red * 255f).toInt().coerceIn(0, 255),
    (color.green * 255f).toInt().coerceIn(0, 255),
    (color.blue * 255f).toInt().coerceIn(0, 255)
)

/**
 * Additive glow sprite draw: a cached white radial bitmap scaled to the
 * requested radius, tinted per particle and blended with [BlendMode.Plus]
 * for true neon bloom without allocating a radial-gradient Brush.
 */
internal fun DrawScope.drawGlowSprite(
    sprite: ImageBitmap,
    center: Offset,
    radius: Float,
    color: Color
) {
    if (color.alpha <= 0f || radius <= 0f) return
    val topLeft = Offset(center.x - radius, center.y - radius)
    withTransform({
        scale(
            scaleX = spriteLocalScale(radius),
            scaleY = spriteLocalScale(radius),
            pivot = topLeft
        )
    }) {
        drawImage(
            image = sprite,
            topLeft = topLeft,
            colorFilter = ColorFilter.tint(color),
            blendMode = BlendMode.Plus
        )
    }
}

/** Draws the live spark pool (tap bursts + celebration) scaled to the canvas. */
internal fun DrawScope.drawSparkBurst(
    sparks: SparkBurst,
    palette: List<Color>,
    glowSprite: ImageBitmap,
    sizeScale: Float,
    glowScale: Float
) {
    if (palette.isEmpty()) return
    val w = size.width
    val h = size.height
    val d = density
    val paletteSize = palette.size
    for (i in 0 until sparks.active) {
        val s = sparks[i]
        val fade = (s.life / s.ttl).coerceIn(0f, 1f)
        val color = palette[((s.colorIndex % paletteSize) + paletteSize) % paletteSize]
        val center = Offset(s.x * w, s.y * h)
        val r = (2.2f + 3.0f * s.size) * sizeScale * d
        drawGlowSprite(
            glowSprite,
            center,
            r * 3.0f,
            color.copy(alpha = (fade * 0.5f * glowScale).coerceIn(0f, 1f))
        )
        val tail = Offset(
            center.x - s.vx * 0.035f * w,
            center.y - s.vy * 0.035f * h
        )
        drawLine(
            color.copy(alpha = fade * 0.55f),
            start = tail,
            end = center,
            strokeWidth = (r * 0.55f).coerceAtLeast(1f),
            cap = StrokeCap.Round
        )
        drawCircle(
            colorMix(color, Color.White, 0.45f).copy(alpha = fade * 0.9f),
            radius = (r * 0.55f).coerceAtLeast(1f),
            center = center
        )
    }
}

/** Draws live tap ripples: concentric fading rings + a soft center glow. */
internal fun DrawScope.drawRipples(
    ripples: RipplePool,
    palette: List<Color>,
    glowSprite: ImageBitmap,
    glowScale: Float
) {
    if (palette.isEmpty() || ripples.active == 0) return
    val w = size.width
    val h = size.height
    val d = density
    val minSide = size.minDimension
    for (i in 0 until ripples.active) {
        val p01 = ripples.age01(i)
        val center = Offset(ripples.x(i) * w, ripples.y(i) * h)
        val color = palette[
            ((ripples.colorIndex(i) % palette.size) + palette.size) % palette.size
        ]
        val baseR = (0.05f + 0.42f * p01) * minSide
        for (k in 0..2) {
            val r = baseR * (1f - 0.22f * k)
            if (r <= 0f) continue
            val alpha = ((1f - p01) * (0.50f - 0.14f * k) * (0.55f + 0.45f * glowScale))
                .coerceIn(0f, 1f)
            drawCircle(
                color = color.copy(alpha = alpha),
                radius = r,
                center = center,
                style = Stroke(width = (2.6f - 1.4f * p01) * d)
            )
        }
        drawGlowSprite(
            glowSprite,
            center,
            (0.10f + 0.20f * p01) * minSide,
            color.copy(
                alpha = ((1f - p01) * 0.22f * (0.5f + 0.5f * glowScale)).coerceIn(0f, 1f)
            )
        )
    }
}

/**
 * Cheapest ambient tier: two slowly breathing additive glows. Used at
 * critically low battery (instead of particles or the AGSL shader) so
 * the background still feels alive for ~zero GPU/CPU cost per frame.
 */
internal fun DrawScope.drawBreathingGlow(
    timeSeconds: Float,
    palette: List<Color>,
    glowSprite: ImageBitmap,
    glowScale: Float
) {
    if (palette.isEmpty()) return
    val minSide = size.minDimension
    val w = size.width
    val h = size.height
    val breath = 0.5f + 0.5f * sin(timeSeconds * 1.57f)
    val glow = (0.55f + 0.45f * glowScale).coerceIn(0f, 1.3f)
    drawGlowSprite(
        glowSprite,
        Offset(w * 0.5f, h * 0.38f),
        minSide * (0.95f + 0.15f * breath),
        palette[0].copy(alpha = (0.10f + 0.10f * breath) * glow)
    )
    drawGlowSprite(
        glowSprite,
        Offset(w * 0.5f, h * 0.62f),
        minSide * (0.80f + 0.12f * (1f - breath)),
        palette[palette.size - 1].copy(alpha = (0.07f + 0.07f * (1f - breath)) * glow)
    )
}

/**
 * Steps and draws the constellation network: grid-hashed line_linked
 * edges, glowing nodes, plus grab tethers or repulse/push feedback.
 */
internal fun DrawScope.drawConstellation(
    field: ConstellationField,
    runtime: AmbientRuntime,
    dt: Float,
    timeSeconds: Float,
    touchMode: AmbientTouchMode,
    interaction: AmbientInteractionState?,
    palette: List<Color>,
    glowSprite: ImageBitmap,
    sizeScale: Float,
    glowScale: Float
) {
    if (palette.isEmpty()) return
    val w = size.width
    val h = size.height
    field.resize(w, h)
    val touchState = if (interaction != null && interaction.active) interaction else null
    val tx = touchState?.x ?: -1f
    val ty = touchState?.y ?: -1f
    val strength = when {
        touchState == null -> 0f
        touchMode == AmbientTouchMode.REPULSE -> 1f
        touchMode == AmbientTouchMode.PUSH -> 1.8f
        else -> 0f
    }
    val attractStrength =
        if (touchState != null && touchMode == AmbientTouchMode.ATTRACT) 1.3f else 0f
    val slowNearTouch = touchState != null && touchMode == AmbientTouchMode.SLOW
    field.step(
        dt.coerceIn(0f, 0.05f), tx, ty, strength,
        attractStrength = attractStrength,
        slowNearTouch = slowNearTouch
    )

    val d = density
    val paletteSize = palette.size
    // Depth parallax while touching: near layers shift more than far ones.
    fun parallaxOffset(idx: Int): Offset {
        if (touchState == null) return Offset.Zero
        val depthI = field.depth[idx]
        return Offset(
            (tx - w * 0.5f) * 0.04f * depthI,
            (ty - h * 0.5f) * 0.04f * depthI
        )
    }
    val linkBaseOpacity = (0.50f * (0.65f + 0.35f * glowScale)).coerceIn(0f, 0.8f)
    val linkCount = field.links(runtime.links)
    for (k in 0 until linkCount) {
        val i = runtime.links[k * 3].toInt()
        val j = runtime.links[k * 3 + 1].toInt()
        val fade = runtime.links[k * 3 + 2]
        if (i !in 0 until field.activeCount || j !in 0 until field.activeCount) continue
        val alpha = (fade * linkBaseOpacity).coerceIn(0f, 1f)
        val startOff = parallaxOffset(i)
        val endOff = parallaxOffset(j)
        drawLine(
            color = palette[i % paletteSize].copy(alpha = alpha),
            start = Offset(field.x[i] + startOff.x, field.y[i] + startOff.y),
            end = Offset(field.x[j] + endOff.x, field.y[j] + endOff.y),
            strokeWidth = 1.1f * d,
            cap = StrokeCap.Round
        )
    }

    val glowAlpha = (0.55f * glowScale).coerceIn(0f, 1f)
    val bubbleRadius = field.maxDist * 1.4f
    for (i in 0 until field.activeCount) {
        val color = palette[i % paletteSize]
        val depthI = field.depth[i]
        val drawOff = parallaxOffset(i)
        val center = Offset(field.x[i] + drawOff.x, field.y[i] + drawOff.y)
        val nodeScale = 0.8f + 0.4f * (((i * 37) % 5) / 4f)
        var core = 1.9f * nodeScale * sizeScale * d * (0.65f + 0.7f * depthI)
        var nodeGlow = (glowAlpha * (0.55f + 0.8f * depthI)).coerceIn(0f, 1f)
        if (touchState != null && touchMode == AmbientTouchMode.BUBBLE) {
            val bdx = field.x[i] - tx
            val bdy = field.y[i] - ty
            val bdist = sqrt(bdx * bdx + bdy * bdy)
            if (bdist < bubbleRadius) {
                val grow = 1f - bdist / bubbleRadius
                core *= 1f + 1.6f * grow
                nodeGlow = (nodeGlow * (1f + 0.8f * grow)).coerceIn(0f, 1f)
            }
        }
        if (nodeGlow > 0f) {
            drawGlowSprite(
                glowSprite,
                center,
                core * 4.2f,
                color.copy(alpha = nodeGlow * 0.50f)
            )
        }
        drawCircle(
            colorMix(color, Color.White, 0.35f).copy(alpha = 0.9f),
            radius = core,
            center = center
        )
    }

    if (touchState != null) {
        val touch = Offset(touchState.x, touchState.y)
        if (touchMode == AmbientTouchMode.GRAB) {
            val nearestCount = field.nearest(tx, ty, runtime.nearest, runtime.nearest.size)
            val maxTether = field.maxDist * 1.6f
            val tetherBase = (0.70f * (0.5f + 0.5f * glowScale)).coerceIn(0f, 1f)
            for (k in 0 until nearestCount) {
                val idx = runtime.nearest[k]
                if (idx !in 0 until field.activeCount) continue
                val nodeOff = parallaxOffset(idx)
                val node = Offset(field.x[idx] + nodeOff.x, field.y[idx] + nodeOff.y)
                val ddx = node.x - touch.x
                val ddy = node.y - touch.y
                val dist = sqrt(ddx * ddx + ddy * ddy)
                if (dist < maxTether) {
                    val alpha = (1f - dist / maxTether) * tetherBase
                    drawLine(
                        color = palette[idx % paletteSize].copy(alpha = alpha),
                        start = node,
                        end = touch,
                        strokeWidth = 1.3f * d,
                        cap = StrokeCap.Round
                    )
                }
            }
            drawGlowSprite(
                glowSprite,
                touch,
                24f * d * sizeScale,
                Color.White.copy(alpha = tetherBase)
            )
            drawCircle(
                Color.White.copy(alpha = 0.85f),
                radius = 2.6f * d * sizeScale,
                center = touch
            )
        } else {
            val pulse = 18f + 8f * sin(timeSeconds * 4f)
            drawCircle(
                color = palette[0].copy(
                    alpha = if (touchMode == AmbientTouchMode.REPULSE) 0.35f else 0.5f
                ),
                radius = pulse * d * sizeScale,
                center = touch,
                style = Stroke(width = 1.4f * d)
            )
            if (glowScale > 0f) {
                drawGlowSprite(
                    glowSprite,
                    touch,
                    28f * d * sizeScale,
                    palette[0].copy(alpha = (0.22f * glowScale).coerceIn(0f, 1f))
                )
            }
        }
    }
}

/** Draws the Hex / Circuit Pulse board: faint traces + falling tokens. */
internal fun DrawScope.drawCircuitPulse(
    field: CircuitField,
    cycle: Float,
    palette: List<Color>,
    textPaint: AndroidPaint,
    sizeScale: Float
) {
    if (palette.isEmpty()) return
    val w = size.width
    val h = size.height
    val d = density
    val paletteSize = palette.size
    for (seg in field.traces) {
        val color = palette[((seg.colorIndex % paletteSize) + paletteSize) % paletteSize]
        val vertical = seg.x1 == seg.x2
        val alpha = if (vertical) 0.10f else 0.06f
        drawLine(
            color = color.copy(alpha = alpha),
            start = Offset(seg.x1 * w, seg.y1 * h),
            end = Offset(seg.x2 * w, seg.y2 * h),
            strokeWidth = 1.1f * d,
            cap = StrokeCap.Round
        )
        drawCircle(
            color = color.copy(alpha = alpha * 1.6f),
            radius = 1.5f * d,
            center = Offset(seg.x1 * w, seg.y1 * h)
        )
    }
    textPaint.textSize = 10.5f * sizeScale * d * fontScale
    textPaint.textAlign = AndroidPaint.Align.CENTER
    textPaint.typeface = Typeface.MONOSPACE
    textPaint.isAntiAlias = true
    val labels = field.labels
    for (token in field.tokens) {
        val yNorm = field.tokenY(token, cycle)
        val edge = when {
            yNorm < 0.08f -> yNorm / 0.08f
            yNorm > 0.92f -> (1f - yNorm) / 0.08f
            else -> 1f
        }.coerceIn(0f, 1f)
        val color = palette[((token.colorIndex % paletteSize) + paletteSize) % paletteSize]
        val alpha = (0.14f + 0.36f * edge).coerceIn(0f, 1f)
        textPaint.color = argbInt(color.copy(alpha = alpha))
        val label = labels[token.labelIndex % labels.size]
        val y = yNorm * h
        drawIntoCanvas { canvas ->
            canvas.nativeCanvas.drawText(label, token.x * w, y, textPaint)
        }
    }
}

/** Draws the additive-blob fallback for Aurora Mesh on pre-Android-13 or shader failure. */
internal fun DrawScope.drawAuroraFallback(
    timeSeconds: Float,
    glowScale: Float,
    palette: List<Color>,
    glowSprite: ImageBitmap
) {
    if (palette.isEmpty()) return
    val minSide = size.minDimension
    val w = size.width
    val h = size.height
    val t = timeSeconds
    val glow = (0.55f + 0.45f * glowScale).coerceIn(0f, 1.3f)
    for (k in 0 until 4) {
        val color = palette[k % palette.size]
        val phase = k * 1.7f
        val cx = w * (0.5f + 0.32f * sin(t * (0.11f + k * 0.017f) + phase))
        val cy = h * (0.5f + 0.28f * cos(t * (0.09f + k * 0.013f) + phase * 1.3f))
        val radius = minSide * (0.55f + 0.10f * sin(t * 0.17f + phase * 2f))
        drawGlowSprite(
            glowSprite,
            Offset(cx, cy),
            radius,
            color.copy(alpha = (0.20f * glow).coerceIn(0f, 1f))
        )
    }
    val bandColor = palette[palette.size - 1]
    val bandY = h * (0.45f + 0.12f * sin(t * 0.23f))
    drawGlowSprite(
        glowSprite,
        Offset(w * 0.5f, bandY),
        minSide * 0.9f,
        bandColor.copy(alpha = (0.12f * glow).coerceIn(0f, 1f))
    )
}

private interface AuroraRendererApi {
    fun draw(scope: DrawScope, timeSeconds: Float, glowScale: Float, palette: List<Color>): Boolean
}

@RequiresApi(Build.VERSION_CODES.TIRAMISU)
private fun createAuroraRendererApi33(): AuroraRendererApi? =
    runCatching { AuroraShaderApi33() }.getOrNull()

/** Hosts the optional AGSL RuntimeShader aurora on Android 13+. */
internal class AuroraMeshRenderer {
    private val api33: AuroraRendererApi? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            createAuroraRendererApi33()
        } else {
            null
        }

    /** Returns true when the GPU shader drew; false asks the caller to fall back. */
    fun draw(
        scope: DrawScope,
        timeSeconds: Float,
        glowScale: Float,
        palette: List<Color>
    ): Boolean = api33?.draw(scope, timeSeconds, glowScale, palette) ?: false
}

private const val AURORA_AGSL = """
uniform float2 uSize;
uniform float uTime;
uniform float uGlow;
uniform float4 uColorA;
uniform float4 uColorB;
uniform float4 uColorC;

half4 main(float2 fragCoord) {
    float2 uv = fragCoord / max(uSize, float2(1.0, 1.0));
    float t = uTime;
    float w1 = sin(uv.x * 3.2 + t * 0.33 + sin(uv.y * 2.4 + t * 0.21) * 1.3);
    float w2 = sin(uv.y * 4.1 - t * 0.26 + uv.x * 2.2);
    float w3 = sin((uv.x + uv.y) * 2.8 + t * 0.19);
    float blendA = 0.5 + 0.5 * w1;
    float blendB = 0.5 + 0.5 * w2;
    float band1 = smoothstep(0.50, 1.0, 0.5 + 0.5 * sin(uv.y * 6.2831 + w1 * 1.9 + t * 0.35));
    float band2 = smoothstep(0.55, 1.0, 0.5 + 0.5 * sin(uv.x * 5.4 - t * 0.24 + w2 * 1.4));
    float3 base = uColorA.rgb * (blendA * 0.50)
               + uColorB.rgb * (blendB * 0.40)
               + uColorC.rgb * ((0.5 + 0.5 * w3) * 0.35);
    float3 ribbons = uColorB.rgb * (band1 * 0.50)
                   + uColorC.rgb * (band2 * 0.40);
    float glow = 0.45 + 0.55 * uGlow;
    float3 col = (base * 0.55 + ribbons * 0.65) * glow;
    float edge = smoothstep(0.0, 0.12, uv.x) * smoothstep(0.0, 0.12, 1.0 - uv.x)
               * smoothstep(0.0, 0.10, uv.y) * smoothstep(0.0, 0.10, 1.0 - uv.y);
    float alpha = 0.85 * edge;
    return half4(col.x * alpha, col.y * alpha, col.z * alpha, alpha);
}
"""

@RequiresApi(Build.VERSION_CODES.TIRAMISU)
private class AuroraShaderApi33 : AuroraRendererApi {
    private val shader: RuntimeShader? =
        runCatching { RuntimeShader(AURORA_AGSL) }.getOrNull()
    private val paint = AndroidPaint(AndroidPaint.ANTI_ALIAS_FLAG)
    private val sizeU = FloatArray(2)
    private val colorA = FloatArray(4)
    private val colorB = FloatArray(4)
    private val colorC = FloatArray(4)

    private fun fill(dest: FloatArray, color: Color) {
        dest[0] = color.red
        dest[1] = color.green
        dest[2] = color.blue
        dest[3] = color.alpha
    }

    override fun draw(
        scope: DrawScope,
        timeSeconds: Float,
        glowScale: Float,
        palette: List<Color>
    ): Boolean {
        val s = shader ?: return false
        val w = scope.size.width
        val h = scope.size.height
        if (w <= 0f || h <= 0f) return false
        return runCatching {
            sizeU[0] = w
            sizeU[1] = h
            fill(colorA, palette.getOrElse(0) { Color.Transparent })
            fill(colorB, palette.getOrElse(1) { Color.Transparent })
            fill(colorC, palette.getOrElse(2) { Color.Transparent })
            s.setFloatUniform("uSize", sizeU)
            s.setFloatUniform("uTime", timeSeconds)
            s.setFloatUniform("uGlow", glowScale.coerceIn(0f, 1.5f))
            s.setFloatUniform("uColorA", colorA)
            s.setFloatUniform("uColorB", colorB)
            s.setFloatUniform("uColorC", colorC)
            paint.shader = s
            scope.drawIntoCanvas { canvas ->
                canvas.nativeCanvas.drawRect(0f, 0f, w, h, paint)
            }
            true
        }.getOrDefault(false)
    }
}
