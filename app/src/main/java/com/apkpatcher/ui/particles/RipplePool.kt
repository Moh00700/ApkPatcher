package com.apkpatcher.ui.particles

/**
 * Pool of expanding tap ripples (concentric fading rings) in normalized
 * 0..1 canvas coordinates. Compact array like [SparkBurst]: alive
 * ripples are always indices `0 until active`, stepping is O(active)
 * with zero allocation, and spawning into a full pool replaces the
 * oldest ripple instead of dropping the tap.
 */
class RipplePool(capacity: Int = 8) {
    init {
        require(capacity in 1..32) { "capacity out of range" }
    }

    private val cap: Int = capacity
    private val xs = FloatArray(capacity)
    private val ys = FloatArray(capacity)
    private val ages = FloatArray(capacity)
    private val seqs = IntArray(capacity)
    private var nextSeq = 0

    /** Number of live ripples (always `0 until active`). */
    var active: Int = 0
        private set

    /** Spawns a ripple at normalized ([nx], [ny]); returns its slot index. */
    fun spawn(nx: Float, ny: Float): Int {
        val idx = if (active < cap) {
            active++
        } else {
            var oldest = 0
            for (i in 1 until active) if (ages[i] > ages[oldest]) oldest = i
            oldest
        }
        xs[idx] = nx.coerceIn(0f, 1f)
        ys[idx] = ny.coerceIn(0f, 1f)
        ages[idx] = 0f
        seqs[idx] = nextSeq++
        return idx
    }

    /** Advances ripples by [dt] seconds, compacting expired ones. */
    fun step(dt: Float): Int {
        var i = 0
        while (i < active) {
            ages[i] += dt
            if (ages[i] >= TTL_SECONDS) {
                active--
                if (i != active) {
                    xs[i] = xs[active]
                    ys[i] = ys[active]
                    ages[i] = ages[active]
                    seqs[i] = seqs[active]
                }
                continue
            }
            i++
        }
        return active
    }

    fun x(index: Int): Float = xs[index]
    fun y(index: Int): Float = ys[index]

    /** 0 at spawn, 1 at expiry. */
    fun age01(index: Int): Float = (ages[index] / TTL_SECONDS).coerceIn(0f, 1f)

    /** Monotonic spawn counter (renderer cycles palette colors with it). */
    fun colorIndex(index: Int): Int = seqs[index]

    companion object {
        const val TTL_SECONDS = 1.15f
    }
}
