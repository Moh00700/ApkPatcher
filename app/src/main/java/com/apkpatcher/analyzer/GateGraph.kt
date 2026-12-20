package com.apkpatcher.analyzer

/**
 * Small, dependency-free call-graph helpers.
 *
 * The analyzer uses this to answer a single question for every premium-gate
 * candidate: "can real UI entry points actually reach this method, and how?"
 * Gates that are reachable from many entry points are much more likely to be
 * the root of the entitlement logic than a random boolean getter.
 *
 * Deliberately pure (no dexlib2 types) so it is unit-testable on the JVM.
 */
internal object GateGraph {

    /** One shortest caller path from [source] down to the analysed target. */
    data class Reach(val source: String, val path: List<String>)

    /**
     * Walks [incoming] (callee -> direct callers) backwards from [target].
     *
     * Returns one shortest path per reachable source, where a node is a source
     * when [isSource] returns true. Source nodes are not expanded further, so a
     * path always starts at an entry point. Cycles are handled with a visited
     * set, and the walk is bounded by [maxDepth] (path length) and [maxVisited]
     * nodes so a pathological graph cannot hang the scan.
     */
    fun ancestors(
        target: String,
        incoming: Map<String, Set<String>>,
        isSource: (String) -> Boolean,
        maxDepth: Int = 8,
        maxVisited: Int = 3000
    ): List<Reach> {
        val found = LinkedHashMap<String, List<String>>()
        val visited = HashSet<String>()
        val queue = ArrayDeque<Pair<String, List<String>>>()
        queue.add(target to listOf(target))
        visited.add(target)
        var processed = 0

        while (queue.isNotEmpty() && processed < maxVisited) {
            val (node, path) = queue.removeFirst()
            processed++
            if (path.size >= maxDepth) continue
            for (caller in incoming[node].orEmpty()) {
                if (caller in visited) continue
                visited.add(caller)
                val callerPath = listOf(caller) + path
                if (isSource(caller)) {
                    found[caller] = callerPath
                } else {
                    queue.add(caller to callerPath)
                }
            }
        }
        return found.map { Reach(it.key, it.value) }
    }
}
