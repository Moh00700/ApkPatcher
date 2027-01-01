package com.apkpatcher.ui.particles

/**
 * Uniform-grid spatial hash for O(n) proximity queries.
 *
 * Positions must be non-negative screen-space floats. Each step the
 * caller rebuilds the buckets ([clear] + [insert] for every element);
 * a query at (x, y) then only examines the 3×3 neighbourhood of cells
 * around it — which is what keeps constellation `line_linked` checks
 * linear in the node count instead of quadratic, even at 60–120 fps.
 */
class SpatialGridHash(private val cellSize: Float) {
    init {
        require(cellSize > 0f) { "cellSize must be > 0" }
    }

    private val buckets = HashMap<Int, ArrayList<Int>>()
    /** Monotonic stamp used to dedupe ids shared across neighbour cells. */
    private var stamp = 1
    /** Grown in place as larger ids arrive; indexed by element id. */
    private var seen = IntArray(0)

    /**
     * Drops all inserted ids but keeps bucket allocations warm. If the
     * key set has grown very large (long sessions wandering many cells),
     * compacts wholesale so unused keys do not accumulate forever; the
     * common case stays allocation-free.
     */
    fun clear() {
        if (buckets.size > 8192) {
            buckets.clear()
        } else {
            for (b in buckets.values) b.clear()
        }
    }

    /** Records [id] at position (x, y). */
    fun insert(id: Int, x: Float, y: Float) {
        val bucket = buckets.getOrPut(keyOf(x, y)) { ArrayList(4) }
        bucket.add(id)
    }

    /**
     * Collects the unique ids sitting in the 3×3 cell neighbourhood of
     * (x, y) into [out] (appended; dedup stamps prevent double-adds
     * when one element is visible from several neighbouring cells).
     * Each call gets a fresh stamp, so repeated queries never dedupe
     * against each other. Returns how many ids were appended.
     */
    fun neighbors(x: Float, y: Float, out: ArrayList<Int>): Int {
        stamp++
        if (stamp == Int.MAX_VALUE) {
            seen.fill(0)
            stamp = 1
        }
        val cx = (x / cellSize).toInt()
        val cy = (y / cellSize).toInt()
        var n = 0
        for (dx in -1..1) {
            for (dy in -1..1) {
                val bucket = buckets[keyOf(cx + dx, cy + dy)] ?: continue
                for (id in bucket) {
                    if (seen.size <= id) seen = seen.copyOf(id + 1)
                    if (seen[id] != stamp) {
                        seen[id] = stamp
                        out.add(id)
                        n++
                    }
                }
            }
        }
        return n
    }

    private fun keyOf(cx: Int, cy: Int): Int = cx * 73856093 xor cy * 19349663

    private fun keyOf(x: Float, y: Float): Int =
        keyOf((x / cellSize).toInt(), (y / cellSize).toInt())
}
