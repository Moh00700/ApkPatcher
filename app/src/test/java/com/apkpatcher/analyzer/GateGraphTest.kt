package com.apkpatcher.analyzer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class GateGraphTest {

    @Test
    fun findsShortestPathFromEntryPoint() {
        val incoming = mapOf(
            "t" to setOf("b"),
            "b" to setOf("entry")
        )
        val reaches = GateGraph.ancestors("t", incoming, { it == "entry" })
        assertEquals(1, reaches.size)
        assertEquals(listOf("entry", "b", "t"), reaches[0].path)
    }

    @Test
    fun reportsEveryReachableSource() {
        val incoming = mapOf(
            "t" to setOf("a", "b"),
            "a" to setOf("entry1"),
            "b" to setOf("entry2")
        )
        val reaches = GateGraph.ancestors("t", incoming, { it.startsWith("entry") })
        assertEquals(setOf("entry1", "entry2"), reaches.map { it.source }.toSet())
        assertEquals(listOf("entry1", "a", "t"), reaches.first { it.source == "entry1" }.path)
    }

    @Test
    fun terminatesOnCycles() {
        val incoming = mapOf(
            "t" to setOf("a"),
            "a" to setOf("b"),
            "b" to setOf("a", "entry")
        )
        val reaches = GateGraph.ancestors("t", incoming, { it == "entry" })
        assertEquals(1, reaches.size)
        assertEquals(listOf("entry", "b", "a", "t"), reaches[0].path)
    }

    @Test
    fun respectsDepthLimit() {
        val incoming = mapOf(
            "t" to setOf("m1"),
            "m1" to setOf("m2"),
            "m2" to setOf("m3"),
            "m3" to setOf("entry")
        )
        assertTrue(GateGraph.ancestors("t", incoming, { it == "entry" }, maxDepth = 3).isEmpty())
        assertEquals(1, GateGraph.ancestors("t", incoming, { it == "entry" }, maxDepth = 5).size)
    }

    @Test
    fun sourceNodesAreNotExpanded() {
        val incoming = mapOf(
            "t" to setOf("entry"),
            "entry" to setOf("outer")
        )
        val reaches = GateGraph.ancestors("t", incoming, { it == "entry" })
        assertEquals(listOf("entry", "t"), reaches[0].path)
    }

    @Test
    fun unreachableTargetHasNoSources() {
        val incoming = mapOf("t" to setOf("a"))
        assertTrue(GateGraph.ancestors("t", incoming, { it == "entry" }).isEmpty())
    }

    @Test
    fun respectsVisitedBudget() {
        val incoming = (0 until 100).associate { i ->
            "n$i" to setOf("n${i + 1}")
        } + mapOf("n100" to setOf("entry"))
        assertTrue(
            GateGraph.ancestors("n0", incoming, { it == "entry" }, maxDepth = 200, maxVisited = 10)
                .isEmpty()
        )
    }
}
