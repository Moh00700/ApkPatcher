package com.apkpatcher.ui.particles

import kotlin.random.Random

/** One faint PCB trace segment in normalized 0..1 board space. */
data class CircuitSegment(
    val x1: Float,
    val y1: Float,
    val x2: Float,
    val y2: Float,
    val colorIndex: Int
)

/** One falling hex/instruction token in normalized board space. */
data class CircuitToken(
    val x: Float,
    val phase: Float,
    val speed: Float,
    val labelIndex: Int,
    val colorIndex: Int
)

/**
 * Deterministic layout for the Hex / Circuit Pulse preset: a small PCB
 * of orthogonal traces plus falling token positions. Pure data so the
 * layout and token motion are unit-testable without Compose.
 */
class CircuitField(
    seed: Long = 0xC1C017L,
    tokenCount: Int = 28,
    traceCount: Int = 14
) {
    init {
        require(tokenCount in 0..128) { "tokenCount out of range" }
        require(traceCount in 0..64) { "traceCount out of range" }
    }

    /** Token labels (short enough to read at particle sizes). */
    val labels: Array<String> = arrayOf(
        "0x00", "0xFF", "RET", "0x1A", "NOP", "ADD", "0x7F", "HLT"
    )

    val traces: List<CircuitSegment>
    val tokens: List<CircuitToken>
    /** X columns of the vertical trace spines (tokens fall along these). */
    val columns: List<Float>

    init {
        val rnd = Random(seed)
        val cols = List(5) { (0.10f + it * 0.20f) + (rnd.nextFloat() - 0.5f) * 0.04f }
        columns = cols
        val built = ArrayList<CircuitSegment>(traceCount)
        for (i in 0 until traceCount) {
            val col = cols[rnd.nextInt(cols.size)]
            val y0 = rnd.nextFloat() * 0.9f
            val x0 = col + (if (rnd.nextBoolean()) 0.06f else -0.06f)
            val y1 = (y0 + 0.08f + rnd.nextFloat() * 0.16f).coerceAtMost(1f)
            // Horizontal stub into the vertical spine, then the spine run.
            built.add(
                CircuitSegment(
                    x1 = x0, y1 = y1,
                    x2 = col, y2 = y1,
                    colorIndex = rnd.nextInt(3)
                )
            )
            built.add(
                CircuitSegment(
                    x1 = col, y1 = y1,
                    x2 = col, y2 = y0,
                    colorIndex = rnd.nextInt(3)
                )
            )
        }
        traces = built
        val builtTokens = ArrayList<CircuitToken>(tokenCount)
        for (i in 0 until tokenCount) {
            val col = cols[rnd.nextInt(cols.size)]
            builtTokens.add(
                CircuitToken(
                    x = col,
                    phase = rnd.nextFloat(),
                    speed = 0.16f + rnd.nextFloat() * 0.34f,
                    labelIndex = rnd.nextInt(labels.size),
                    colorIndex = rnd.nextInt(3)
                )
            )
        }
        tokens = builtTokens
    }

    /** Token's normalized Y at [cycle] (cycles per 16-second loop). */
    fun tokenY(token: CircuitToken, cycle: Float): Float {
        val raw = token.phase + cycle * token.speed
        val r = raw % 1f
        return if (r < 0f) r + 1f else r
    }
}
