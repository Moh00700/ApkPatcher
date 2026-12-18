package com.apkpatcher.analyzer

import java.util.Locale

/**
 * Safe, minimal text rewrites for plain-JavaScript premium gates.
 *
 * Only local boolean guards are touched:
 *  - `isPremium = false`  -> `isPremium = true`
 *  - `{ isPremium: false }` -> `{ isPremium: true }`
 *  - `if (!isPremium)`    -> `if (false)`  (takes the non-locked branch)
 *  - `if (isPremium)`     -> `if (true)`
 *  - `if (isPremium === false)` -> `if (false)`
 *  - `if (isPremium === true)`  -> `if (true)`
 *
 * Nothing else is modified. Hermes bytecode is handled manually by the caller.
 */
object JsGatePatcher {
    data class TextResult(
        val text: String,
        val applied: Map<String, List<String>>,
        val edits: Int
    )

    fun rewrite(text: String, tokens: Collection<String>): TextResult {
        var out = text
        val applied = LinkedHashMap<String, List<String>>()
        var totalEdits = 0

        val unique = tokens
            .filter { it.isNotBlank() }
            .distinctBy { it.lowercase(Locale.US) }

        for (token in unique) {
            val esc = Regex.escape(token)
            val details = ArrayList<String>()

            // 1. if (!gate)
            val negIf = Regex("(?i)\\bif\\s*\\(\\s*!\\s*(?:this\\.)?$esc(?:\\s*\\(\\s*\\))?\\s*\\)")
            val r1 = replaceCount(out, negIf) { _ -> "if (false)" }
            if (r1.second > 0) {
                out = r1.first
                totalEdits += r1.second
                details.add("if (!$token) → if (false) ×${r1.second}")
            }

            // 2. if (gate)
            val plainIf = Regex("(?i)\\bif\\s*\\(\\s*(?:this\\.)?$esc(?:\\s*\\(\\s*\\))?\\s*\\)")
            val r2 = replaceCount(out, plainIf) { _ -> "if (true)" }
            if (r2.second > 0) {
                out = r2.first
                totalEdits += r2.second
                details.add("if ($token) → if (true) ×${r2.second}")
            }

            // 3. if (gate === false) / if (gate == false)
            val falseCmp = Regex("(?i)\\bif\\s*\\(\\s*(?:this\\.)?$esc\\s*===?\\s*false\\s*\\)")
            val r3 = replaceCount(out, falseCmp) { _ -> "if (false)" }
            if (r3.second > 0) {
                out = r3.first
                totalEdits += r3.second
                details.add("if ($token === false) → if (false) ×${r3.second}")
            }

            // 4. if (gate === true) / if (gate == true)
            val trueCmp = Regex("(?i)\\bif\\s*\\(\\s*(?:this\\.)?$esc\\s*===?\\s*true\\s*\\)")
            val r4 = replaceCount(out, trueCmp) { _ -> "if (true)" }
            if (r4.second > 0) {
                out = r4.first
                totalEdits += r4.second
                details.add("if ($token === true) → if (true) ×${r4.second}")
            }

            // 5. gate = false
            val assign = Regex("(?i)\\b((?:this\\.)?$esc\\s*)=(?!=)(\\s*)false\\b")
            val r5 = replaceCount(out, assign) { m ->
                m.groupValues[1] + "=" + m.groupValues[2] + "true"
            }
            if (r5.second > 0) {
                out = r5.first
                totalEdits += r5.second
                details.add("$token = false → true ×${r5.second}")
            }

            // 6. { gate: false } / { "gate": false }
            val prop = Regex("(?i)([{,]\\s*(?:['\"])?$esc(?:['\"])?\\s*:\\s*)false\\b")
            val r6 = replaceCount(out, prop) { m -> m.groupValues[1] + "true" }
            if (r6.second > 0) {
                out = r6.first
                totalEdits += r6.second
                details.add("$token: false → true ×${r6.second}")
            }

            if (details.isNotEmpty()) {
                applied[token.lowercase(Locale.US)] = details
            }
        }

        return TextResult(out, applied, totalEdits)
    }

    private fun replaceCount(
        text: String,
        regex: Regex,
        replacement: (MatchResult) -> String
    ): Pair<String, Int> {
        var count = 0
        val out = regex.replace(text) { match ->
            count++
            replacement(match)
        }
        return out to count
    }
}
