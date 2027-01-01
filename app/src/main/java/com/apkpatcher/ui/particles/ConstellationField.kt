package com.apkpatcher.ui.particles

import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.sqrt
import kotlin.random.Random

/**
 * Stateful constellation network: drifting glowing nodes with
 * `line_linked` edges found through a [SpatialGridHash] (O(n) per
 * frame instead of O(n²)).
 *
 * All coordinates are screen pixels. [resize] rescales homes/positions
 * when the canvas changes; [step] integrates drift, an optional radial
 * repulse around a touch point, and a gentle spring back to each node's
 * home position. Deterministic for a fixed [seed], so motion and links
 * are unit-testable.
 */
class ConstellationField(
    val count: Int,
    private val seed: Long = 0x51A001L,
    val maxDist: Float = 140f
) {
    init {
        require(count in 0..512) { "count out of range" }
    }

    /** Node positions (px), indexed by node id. */
    val x = FloatArray(count)
    val y = FloatArray(count)

    private val vx = FloatArray(count)
    private val vy = FloatArray(count)
    private val homeX = FloatArray(count)
    private val homeY = FloatArray(count)
    private val phase = FloatArray(count)
    private val wanderRate = FloatArray(count)
    private val grid = SpatialGridHash(maxDist)
    /** Reusable per-node distance scratch for [nearest] (no per-frame alloc). */
    private val nearestDists = FloatArray(count)
    private var width = 0f
    private var height = 0f
    private var time = 0f
    private val neighborOut = ArrayList<Int>()

    /** True once [resize] has placed the nodes into a canvas. */
    var initialized: Boolean = false
        private set

    /** Rescales (or initially places) nodes into the w × h canvas. */
    fun resize(w: Float, h: Float) {
        if (w <= 0f || h <= 0f) return
        if (initialized && w == width && h == height) return
        if (!initialized) {
            val rnd = Random(seed)
            for (i in 0 until count) {
                x[i] = rnd.nextFloat() * w
                y[i] = rnd.nextFloat() * h
                homeX[i] = x[i]
                homeY[i] = y[i]
                vx[i] = (rnd.nextFloat() - 0.5f) * 30f
                vy[i] = (rnd.nextFloat() - 0.5f) * 30f
                phase[i] = rnd.nextFloat() * 6.28318f
                wanderRate[i] = 0.2f + rnd.nextFloat() * 0.5f
            }
            initialized = true
        } else {
            val sx = w / width
            val sy = h / height
            for (i in 0 until count) {
                x[i] *= sx
                y[i] *= sy
                homeX[i] *= sx
                homeY[i] *= sy
            }
        }
        width = w
        height = h
    }

    /**
     * Advances the simulation by [dt] seconds (caller clamps spikes).
     * [repulseX]/[repulseY] with [repulseStrength] > 0 pushes nodes
     * radially away from the touch point with spring-damped return.
     */
    fun step(
        dt: Float,
        repulseX: Float = -1f,
        repulseY: Float = -1f,
        repulseStrength: Float = 0f
    ) {
        if (!initialized) return
        if (dt > 0f) {
            time += dt
            val radius = maxDist * 1.6f
            val radiusSq = radius * radius
            for (i in 0 until count) {
                // Slow per-node wander keeps the network alive at rest.
                val wob = cos(time * wanderRate[i] + phase[i]).toFloat()
                vx[i] += wob * 3.5f * dt
                vy[i] += -wob * 3.5f * dt
                if (repulseStrength > 0f) {
                    val dx = x[i] - repulseX
                    val dy = y[i] - repulseY
                    val d2 = dx * dx + dy * dy
                    if (d2 < radiusSq && d2 > 1e-6f) {
                        val d = sqrt(d2)
                        val f = repulseStrength * (1f - d / radius)
                        val impulse = f * 1400f * dt
                        vx[i] += dx / d * impulse
                        vy[i] += dy / d * impulse
                    }
                }
                // Spring home + damping keep the field bounded.
                vx[i] += (homeX[i] - x[i]) * 0.5f * dt
                vy[i] += (homeY[i] - y[i]) * 0.5f * dt
                val damp = (1f - 0.45f * dt).coerceAtLeast(0f)
                vx[i] *= damp
                vy[i] *= damp
                x[i] += vx[i] * dt
                y[i] += vy[i] * dt
                // Torus wrap so nothing piles at the edges.
                if (x[i] < 0f) x[i] += width
                if (x[i] >= width) x[i] -= width
                if (y[i] < 0f) y[i] += height
                if (y[i] >= height) y[i] -= height
            }
        }
        grid.clear()
        for (i in 0 until count) grid.insert(i, x[i], y[i])
    }

    /**
     * Writes `line_linked` triples (i, j, alpha) into [out] (3 floats
     * each; [out].size / 3 caps the result). Alpha is the linear
     * particles.js fade `(1 - dist / maxDist)`; the renderer scales it
     * by its base opacity. Returns the link count.
     */
    fun links(out: FloatArray): Int {
        if (!initialized) return 0
        var n = 0
        val maxLinks = out.size / 3
        for (i in 0 until count) {
            if (n >= maxLinks) break
            neighborOut.clear()
            val found = grid.neighbors(x[i], y[i], neighborOut)
            for (k in 0 until found) {
                val j = neighborOut[k]
                if (j <= i) continue
                val dx = x[i] - x[j]
                val dy = y[i] - y[j]
                val d = sqrt(dx * dx + dy * dy)
                if (d < maxDist) {
                    out[n * 3] = i.toFloat()
                    out[n * 3 + 1] = j.toFloat()
                    out[n * 3 + 2] = 1f - d / maxDist
                    n++
                    if (n >= maxLinks) break
                }
            }
        }
        return n
    }

    /**
     * The [limit] nodes closest to (px, py), nearest first — used for
     * the grab-mode tethers. Writes node ids into [out] (must hold at
     * least [limit] entries); returns how many were written.
     */
    fun nearest(px: Float, py: Float, out: IntArray, limit: Int): Int {
        if (!initialized) return 0
        val want = minOf(limit, count, out.size)
        val dists = nearestDists
        for (i in 0 until count) {
            // Manhattan distance: good enough for tether selection and
            // avoids a sqrt per node per frame.
            dists[i] = abs(x[i] - px) + abs(y[i] - py)
        }
        var written = 0
        while (written < want) {
            var best = -1
            var bestD = Float.MAX_VALUE
            for (i in 0 until count) {
                if (dists[i] < bestD) {
                    bestD = dists[i]
                    best = i
                }
            }
            if (best < 0) break
            out[written] = best
            written++
            dists[best] = Float.MAX_VALUE
        }
        return written
    }
}
