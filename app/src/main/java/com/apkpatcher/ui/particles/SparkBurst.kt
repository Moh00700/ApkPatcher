package com.apkpatcher.ui.particles

import kotlin.random.Random

/**
 * Pool of short-lived spark particles for tap bursts and the
 * "Patch Complete!" celebration. Coordinates are normalized 0..1 so
 * the pool is resolution independent; the renderer scales to the
 * canvas at draw time.
 *
 * The pool is a compact array (alive sparks are always indices
 * `0 until active`); dead sparks are swapped out of the array so
 * stepping costs O(alive) with zero allocation.
 */
class SparkBurst(capacity: Int = 96, seed: Long = 0x5B450CL) {
    init {
        require(capacity in 1..512) { "capacity out of range" }
    }

    private val rnd = Random(seed)
    private val pool = Array(capacity) { Spark() }
    val cap: Int = capacity

    /** Number of live sparks (always `0 until active`). */
    var active: Int = 0
        private set

    data class Spark(
        var x: Float = 0f,
        var y: Float = 0f,
        var vx: Float = 0f,
        var vy: Float = 0f,
        var life: Float = 0f,
        var ttl: Float = 1f,
        var size: Float = 1f,
        var colorIndex: Int = 0
    )

    /**
     * Spawns a 6–10 spark burst at normalized (px, py). Returns the
     * number actually spawned (fewer when the pool is near capacity).
     */
    fun spawnBurst(px: Float, py: Float, n: Int = 0, colorIndex: Int = 0): Int {
        val want = n.takeIf { it in 6..10 } ?: 6 + rnd.nextInt(5)
        val room = cap - active
        val spawn = minOf(want, room).coerceAtLeast(0)
        for (k in 0 until spawn) {
            val s = pool[active + k]
            val angle = rnd.nextFloat() * 6.28318f
            val speed = 0.12f + rnd.nextFloat() * 0.30f
            s.x = px
            s.y = py
            s.vx = kotlin.math.cos(angle) * speed
            s.vy = kotlin.math.sin(angle) * speed
            s.ttl = 0.5f + rnd.nextFloat() * 0.6f
            s.life = s.ttl
            s.size = 0.5f + rnd.nextFloat()
            s.colorIndex = colorIndex
        }
        active += spawn
        return spawn
    }

    /**
     * Advances live sparks by [dt] seconds (gravity-free confetti
     * drift with air drag). Dead sparks are compacted away. Returns
     * the new [active] count.
     */
    fun step(dt: Float): Int {
        var i = 0
        while (i < active) {
            val s = pool[i]
            s.life -= dt
            if (s.life <= 0f) {
                active--
                if (i != active) {
                    // Copy fields, never the reference: pool[i] = pool[active]
                    // would alias the moved spark with the free slot, and
                    // the next spawn would corrupt the live spark.
                    val moved = pool[active]
                    val dst = pool[i]
                    dst.x = moved.x
                    dst.y = moved.y
                    dst.vx = moved.vx
                    dst.vy = moved.vy
                    dst.life = moved.life
                    dst.ttl = moved.ttl
                    dst.size = moved.size
                    dst.colorIndex = moved.colorIndex
                }
                continue
            }
            s.x += s.vx * dt
            s.y += s.vy * dt
            s.vx *= (1f - 0.6f * dt).coerceIn(0f, 1f)
            s.vy *= (1f - 0.6f * dt).coerceIn(0f, 1f)
            i++
        }
        return active
    }

    /** Direct read access for the renderer (`pool[i]`, `0 until active`). */
    operator fun get(index: Int): Spark = pool[index]

    /** True while at least one spark is alive. */
    val isEmpty: Boolean get() = active == 0

    /**
     * A celebration burst: two offset spawns so "Patch Complete!" reads
     * as a small confetti pop rather than a single dot.
     */
    fun spawnCelebration(colorIndex: Int = 0): Int =
        spawnBurst(0.5f, 0.40f, 8, colorIndex) +
            spawnBurst(0.38f, 0.52f, 6, (colorIndex + 1) % 4)
}
