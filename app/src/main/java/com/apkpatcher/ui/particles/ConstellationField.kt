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

    /** Per-node depth layer in 0..1 (0 = far, 1 = near), for size/alpha/parallax. */
    val depth = FloatArray(count)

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

    /**
     * Nodes actually simulated/drawn for the current canvas size:
     * density-by-area (tsParticles `number.density`) so large canvases
     * (tablets, rail layouts) stay populated and small phones stay
     * light. Set by [resize]; never exceeds [count].
     */
    var activeCount: Int = count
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
                depth[i] = rnd.nextFloat()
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
        // ~1 node per 20k px^2: 62 on a 1080x2400 phone at density 3
        // (2.6M px^2 -> capped by count), ~19 on the 480x800 test canvas.
        val byArea = ((w * h) / 20000f).toInt()
        activeCount = byArea.coerceIn(minOf(count, 10), count)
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
        repulseStrength: Float = 0f,
        attractStrength: Float = 0f,
        slowNearTouch: Boolean = false
    ) {
        if (!initialized) return
        if (dt > 0f) {
            time += dt
            val radius = maxDist * 1.6f
            val radiusSq = radius * radius
            val touchActive = repulseStrength > 0f || attractStrength > 0f || slowNearTouch
            for (i in 0 until activeCount) {
                // Slow per-node wander keeps the network alive at rest.
                val wob = cos(time * wanderRate[i] + phase[i]).toFloat()
                vx[i] += wob * 3.5f * dt
                vy[i] += -wob * 3.5f * dt
                if (touchActive) {
                    val dx = x[i] - repulseX
                    val dy = y[i] - repulseY
                    val d2 = dx * dx + dy * dy
                    if (d2 < radiusSq && d2 > 1e-6f) {
                        val d = sqrt(d2)
                        if (repulseStrength > 0f) {
                            val f = repulseStrength * (1f - d / radius)
                            val impulse = f * 1400f * dt
                            vx[i] += dx / d * impulse
                            vy[i] += dy / d * impulse
                        }
                        if (attractStrength > 0f) {
                            val f = attractStrength * (1f - d / radius)
                            val impulse = f * 900f * dt
                            vx[i] -= dx / d * impulse
                            vy[i] -= dy / d * impulse
                        }
                    }
                }
                // Critically-damped spring home (omega = 1.1 rad/s):
                // accel = -k(x-home) - c*v with c = 2*sqrt(k), so nodes
                // settle smoothly instead of the old multiplicative-damp
                // creep/overshoot.
                vx[i] += ((homeX[i] - x[i]) * 1.21f - vx[i] * 2.2f) * dt
                vy[i] += ((homeY[i] - y[i]) * 1.21f - vy[i] * 2.2f) * dt
                if (slowNearTouch) {
                    // tsParticles "slow": extra damping inside the radius.
                    val sdx = x[i] - repulseX
                    val sdy = y[i] - repulseY
                    if (sdx * sdx + sdy * sdy < radiusSq) {
                        val slow = (1f - 2.2f * dt).coerceIn(0f, 1f)
                        vx[i] *= slow
                        vy[i] *= slow
                    }
                }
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
        for (i in 0 until activeCount) grid.insert(i, x[i], y[i])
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
        // Per-node cap keeps the global cap from starving high-index
        // nodes on dense canvases (fair truncation).
        val perNodeCap = 10
        for (i in 0 until activeCount) {
            if (n >= maxLinks) break
            neighborOut.clear()
            val found = grid.neighbors(x[i], y[i], neighborOut)
            var mine = 0
            for (k in 0 until found) {
                if (mine >= perNodeCap || n >= maxLinks) break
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
                    mine++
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
        val want = minOf(limit, activeCount, out.size)
        val dists = nearestDists
        for (i in 0 until activeCount) {
            // Manhattan distance: good enough for tether selection and
            // avoids a sqrt per node per frame.
            dists[i] = abs(x[i] - px) + abs(y[i] - py)
        }
        var written = 0
        while (written < want) {
            var best = -1
            var bestD = Float.MAX_VALUE
            for (i in 0 until activeCount) {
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
