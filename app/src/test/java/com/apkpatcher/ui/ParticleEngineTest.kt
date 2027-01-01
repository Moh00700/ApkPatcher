package com.apkpatcher.ui

import com.apkpatcher.ui.particles.CircuitField
import com.apkpatcher.ui.particles.RipplePool
import com.apkpatcher.ui.particles.ConstellationField
import com.apkpatcher.ui.particles.SparkBurst
import com.apkpatcher.ui.particles.SpatialGridHash
import kotlin.math.sqrt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ParticleEngineTest {

    @Test
    fun spatialGridReturnsOnlyNeighbourhoodIds() {
        val grid = SpatialGridHash(cellSize = 100f)
        grid.clear()
        grid.insert(1, 10f, 10f)
        grid.insert(2, 95f, 95f)
        grid.insert(3, 250f, 250f)
        val out = ArrayList<Int>()
        val n = grid.neighbors(20f, 20f, out)
        assertEquals(2, n)
        assertEquals(listOf(1, 2), out)
        // A fresh query gets its own dedupe stamp.
        val again = ArrayList<Int>()
        assertEquals(2, grid.neighbors(20f, 20f, again))
    }

    @Test
    fun spatialGridCompactsOversizedKeySetOnClear() {
        val grid = SpatialGridHash(cellSize = 100f)
        for (i in 0 until 9000) grid.insert(i, i * 200f, 0f)
        grid.clear() // >8192 keys: wholesale compaction path
        grid.insert(1, 10f, 10f)
        val out = ArrayList<Int>()
        assertEquals(1, grid.neighbors(20f, 20f, out))
        assertEquals(listOf(1), out)
    }

    @Test
    fun ripplePoolSpawnsStepsExpiresAndReplacesOldest() {
        val pool = RipplePool(capacity = 3)
        pool.spawn(0.5f, 0.5f)
        pool.step(0.1f)
        pool.spawn(0.2f, 0.8f)
        pool.spawn(0.9f, 0.1f)
        assertEquals(3, pool.active)
        assertTrue(pool.age01(0) in 0f..1f)
        // Full pool: spawning replaces the oldest ripple.
        val firstSeq = pool.colorIndex(0)
        pool.spawn(0.4f, 0.4f)
        assertEquals(3, pool.active)
        assertTrue(pool.colorIndex(0) != firstSeq || pool.colorIndex(1) != firstSeq)
        repeat(20) { pool.step(0.1f) }
        assertEquals(0, pool.active)
    }

    @Test
    fun constellationDepthStaysInUnitRange() {
        val field = ConstellationField(count = 24, seed = 4L, maxDist = 120f)
        field.resize(800f, 1200f)
        for (i in 0 until field.activeCount) {
            assertTrue(field.depth[i] in 0f..1f)
        }
    }

    @Test
    fun constellationLinksFadeLinearlyWithDistance() {
        val field = ConstellationField(count = 40, seed = 7L, maxDist = 120f)
        field.resize(480f, 800f)
        field.step(0f)
        val out = FloatArray(3 * 2048)
        val links = field.links(out)
        assertTrue(links > 0)
        for (k in 0 until links) {
            val i = out[k * 3].toInt()
            val j = out[k * 3 + 1].toInt()
            assertTrue(i < j)
            val dx = field.x[i] - field.x[j]
            val dy = field.y[i] - field.y[j]
            val dist = sqrt(dx * dx + dy * dy)
            assertTrue(dist < 120f)
            assertEquals(1f - dist / 120f, out[k * 3 + 2], 0.002f)
        }
    }

    @Test
    fun repulsePushesNearestNodeAwayFromTouch() {
        val field = ConstellationField(count = 12, seed = 11L, maxDist = 140f)
        field.resize(1000f, 1000f)
        field.step(0f)
        val out = IntArray(1)
        assertEquals(1, field.nearest(500f, 500f, out, 1))
        val id = out[0]
        val beforeX = field.x[id]
        val touchX = beforeX - 10f
        val touchY = field.y[id]
        field.step(0.05f, touchX, touchY, 1f)
        assertTrue(field.x[id] > beforeX)
    }

    @Test
    fun sparkBurstSpawnsSixToTenAndDecays() {
        val burst = SparkBurst(capacity = 32, seed = 3L)
        val spawned = burst.spawnBurst(0.5f, 0.5f)
        assertTrue(spawned in 6..10)
        assertEquals(spawned, burst.active)
        assertFalse(burst.isEmpty)
        repeat(200) { burst.step(0.05f) }
        assertEquals(0, burst.active)
        assertTrue(burst.isEmpty)
    }

    @Test
    fun celebrationSpawnsMultipleBursts() {
        val burst = SparkBurst(capacity = 32, seed = 5L)
        val spawned = burst.spawnCelebration()
        assertTrue(spawned in 12..20)
        assertEquals(spawned, burst.active)
    }

    @Test
    fun sparkPoolSlotsStayDistinctObjectsAfterDecayAndRespawn() {
        // Regression: swap-remove used to copy the Spark reference, so a
        // respawn corrupted the moved live spark (aliased slot).
        val burst = SparkBurst(capacity = 24, seed = 9L)
        burst.spawnBurst(0.5f, 0.5f, 10)
        repeat(3) { burst.step(0.25f) }
        burst.spawnBurst(0.3f, 0.7f, 8)
        repeat(2) { burst.step(0.2f) }
        burst.spawnBurst(0.8f, 0.2f, 6)
        val refs = (0 until burst.active).map { burst[it] }
        assertEquals(refs.size, refs.toSet().size)
        for (i in refs.indices) {
            for (j in i + 1 until refs.size) {
                assertFalse(refs[i] === refs[j])
            }
        }
    }

    @Test
    fun adaptiveFramePolicyTargetsThirtySixtyAndOneTwentyFps() {
        assertEquals(
            AMBIENT_FRAME_30_NANOS,
            ambientFrameIntervalNanos(levelPercent = 20, charging = false, smoothMotion = false)
        )
        assertEquals(
            AMBIENT_FRAME_30_NANOS,
            ambientFrameIntervalNanos(levelPercent = 34, charging = false, smoothMotion = false)
        )
        assertEquals(
            AMBIENT_FRAME_60_NANOS,
            ambientFrameIntervalNanos(levelPercent = 35, charging = false, smoothMotion = false)
        )
        assertEquals(
            AMBIENT_FRAME_60_NANOS,
            ambientFrameIntervalNanos(levelPercent = 80, charging = false, smoothMotion = false)
        )
        assertEquals(
            AMBIENT_FRAME_120_NANOS,
            ambientFrameIntervalNanos(levelPercent = 20, charging = true, smoothMotion = false)
        )
        assertEquals(
            AMBIENT_FRAME_120_NANOS,
            ambientFrameIntervalNanos(levelPercent = 20, charging = false, smoothMotion = true)
        )
        // Battery-aware off: never capped to 30 fps on low battery.
        assertEquals(
            AMBIENT_FRAME_60_NANOS,
            ambientFrameIntervalNanos(
                levelPercent = 20, charging = false, smoothMotion = false, batteryAware = false
            )
        )
        // Battery-aware on: Smooth motion does not unlock 120 Hz below 20%.
        assertEquals(
            AMBIENT_FRAME_30_NANOS,
            ambientFrameIntervalNanos(
                levelPercent = 10, charging = false, smoothMotion = true, batteryAware = true
            )
        )
        assertEquals(
            AMBIENT_FRAME_120_NANOS,
            ambientFrameIntervalNanos(
                levelPercent = 25, charging = false, smoothMotion = true, batteryAware = true
            )
        )
        // Battery-aware off: Smooth motion unlocks 120 Hz at any level.
        assertEquals(
            AMBIENT_FRAME_120_NANOS,
            ambientFrameIntervalNanos(
                levelPercent = 10, charging = false, smoothMotion = true, batteryAware = false
            )
        )
    }

    @Test
    fun attractPullsNearestNodeTowardTouch() {
        val field = ConstellationField(count = 12, seed = 11L, maxDist = 140f)
        field.resize(1000f, 1000f)
        field.step(0f)
        val out = IntArray(1)
        assertEquals(1, field.nearest(500f, 500f, out, 1))
        val id = out[0]
        val beforeX = field.x[id]
        field.step(0.05f, beforeX - 10f, field.y[id], 0f, attractStrength = 1.3f)
        assertTrue(field.x[id] < beforeX)
    }

    @Test
    fun activeCountScalesWithCanvasArea() {
        val field = ConstellationField(count = 120, seed = 5L, maxDist = 120f)
        field.resize(480f, 800f)
        assertEquals(19, field.activeCount)
        field.resize(2000f, 2000f)
        assertEquals(120, field.activeCount)
    }

    @Test
    fun circuitFieldIsDeterministicAndOrthogonal() {
        val a = CircuitField(seed = 42L, tokenCount = 10, traceCount = 6)
        val b = CircuitField(seed = 42L, tokenCount = 10, traceCount = 6)
        assertEquals(a.traces, b.traces)
        assertEquals(a.tokens, b.tokens)
        assertTrue(a.traces.isNotEmpty())
        assertTrue(a.traces.all { it.x1 == it.x2 || it.y1 == it.y2 })
        assertTrue(a.tokens.all { it.x in 0f..1f && it.speed in 0.1f..0.6f })
        for (token in a.tokens) {
            val y = a.tokenY(token, 2.5f)
            assertTrue(y in 0f..1f)
        }
    }
}
