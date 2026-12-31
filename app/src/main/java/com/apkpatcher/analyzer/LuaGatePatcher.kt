package com.apkpatcher.analyzer

import java.util.Locale

/**
 * Safe, minimal text rewrites for plain-Lua premium gates (LÖVE, Cocos2d-x,
 * Solar2D/Corona, Defold plain scripts, custom Lua embeds).
 *
 * Only local boolean guards are touched. With the gate forced to `true`:
 *  - `gate = false` / `self.gate = false` / `obj.gate = false` -> `... = true`
 *  - `if not gate then` / `elseif not gate then` -> `if false then`
 *  - `if gate then` stays valid (the flag itself now holds true)
 *  - `gate == false`, `gate ~= true`, `false == gate`, `true ~= gate` -> `false`
 *  - `gate == true`, `gate ~= false`, `true == gate`, `false ~= gate` -> `true`
 *  - `function gate() return false end` -> `... return true end`
 *  - `not gate` in any expression -> `false`
 *
 * The tokenizer masks comments (`--`, `--[[ ]]`, `--[=[ ]=]`) and string
 * literals (`"..."`, `'...'`, `[[...]]`, `[=[...]=]`) before matching so text
 * inside them is never rewritten. Nothing else is modified.
 */
object LuaGatePatcher {
    /** Marker set on plain Lua asset findings so the UI and planner allow auto-patch. */
    const val PATCH_ENGINE = "lua"

    data class TextResult(
        val text: String,
        val applied: Map<String, List<String>>,
        val edits: Int
    )

    private const val MASK_CHAR = '\u0001'

    private data class Edit(val start: Int, val end: Int, val replacement: String)

    private class CodeBuffer(var text: String, var masked: String) {
        fun apply(edits: List<Edit>): Int {
            val sorted = edits.sortedBy { it.start }
            val applied = ArrayList<Edit>(sorted.size)
            var cursor = 0
            for (edit in sorted) {
                if (edit.start < cursor || edit.end < edit.start || edit.end > text.length) continue
                if (edit.replacement.indexOf(MASK_CHAR) >= 0) continue
                applied.add(edit)
                cursor = edit.end
            }
            if (applied.isEmpty()) return 0

            val added = applied.sumOf { it.replacement.length - (it.end - it.start) }
            val textOut = StringBuilder(text.length + added)
            val maskedOut = StringBuilder(masked.length + added)
            var oldPos = 0
            for (edit in applied) {
                if (edit.start > oldPos) {
                    textOut.append(text, oldPos, edit.start)
                    maskedOut.append(masked, oldPos, edit.start)
                }
                textOut.append(edit.replacement)
                maskedOut.append(edit.replacement)
                oldPos = edit.end
            }
            if (oldPos < text.length) {
                textOut.append(text, oldPos, text.length)
                maskedOut.append(masked, oldPos, masked.length)
            }
            text = textOut.toString()
            masked = maskedOut.toString()
            return applied.size
        }
    }

    fun rewrite(text: String, tokens: Collection<String>): TextResult {
        if (text.isEmpty()) return TextResult(text, emptyMap(), 0)
        val buffer = CodeBuffer(text, maskedSource(text))
        val applied = LinkedHashMap<String, List<String>>()
        var totalEdits = 0

        val unique = tokens
            .filter { it.isNotBlank() && LUA_TOKEN.matches(it) }
            .distinctBy { it.lowercase(Locale.US) }

        for (token in unique) {
            val esc = Regex.escape(token)
            val idAfter = "(?![A-Za-z0-9_])"
            val idBefore = "(?<![A-Za-z0-9_.])"
            val call = "(?:\\s*\\(\\s*\\))?"
            // Optional dotted/colon chain prefix on a field or method
            // (`self.`, `obj.`, `state.user.`, `a.b:`).
            val prefix = "(?:[A-Za-z_][A-Za-z0-9_]*(?:\\s*[.:]\\s*[A-Za-z_][A-Za-z0-9_]*)*\\s*[.:]\\s*)?"
            val target = "$prefix$esc$idAfter$call"
            val details = ArrayList<String>()

            // 1. function gate() return false end  ->  return true
            val fnReturn = Regex(
                "((?:local\\s+)?function\\s+$prefix$esc\\s*\\(\\s*\\)\\s*return\\s+)false$idAfter"
            )
            val rFn = replaceCode(buffer, fnReturn) { m -> m.groupValues[1] + "true" }
            if (rFn != null) {
                totalEdits += rFn
                details.add("function $token() return false → true ×$rFn")
            }

            // 1b. Anonymous-function gate: `gate = function() return false end`
            // (also table fields: `{ gate = function() return false end }`).
            val anonFn = Regex(
                "((?:local\\s+)?$prefix$esc$idAfter\\s*=\\s*function\\s*\\(\\s*\\)\\s*return\\s+)false$idAfter"
            )
            val rAnon = replaceCode(buffer, anonFn) { m -> m.groupValues[1] + "true" }
            if (rAnon != null) {
                totalEdits += rAnon
                details.add("$token = function() return false → true ×$rAnon")
            }

            // 2. Comparisons against boolean literals in any expression.
            // Forcing the gate true makes these constant.
            val falseCmp = Regex(
                "(?:$idBefore$target\\s*==\\s*false$idAfter|" +
                    "$idBefore$target\\s*~=\\s*true$idAfter|" +
                    "(?<![A-Za-z0-9_])false\\s*==\\s*$target|" +
                    "(?<![A-Za-z0-9_])true\\s*~=\\s*$target)"
            )
            val rFalse = replaceCode(buffer, falseCmp) { "false" }
            if (rFalse != null) {
                totalEdits += rFalse
                details.add("comparison with $token → false ×$rFalse")
            }
            val trueCmp = Regex(
                "(?:$idBefore$target\\s*==\\s*true$idAfter|" +
                    "$idBefore$target\\s*~=\\s*false$idAfter|" +
                    "(?<![A-Za-z0-9_])true\\s*==\\s*$target|" +
                    "(?<![A-Za-z0-9_])false\\s*~=\\s*$target)"
            )
            val rTrue = replaceCode(buffer, trueCmp) { "true" }
            if (rTrue != null) {
                totalEdits += rTrue
                details.add("comparison with $token → true ×$rTrue")
            }

            // 3. not gate (also turns `if not gate then` into `if false then`).
            val notGate = Regex("(?<![A-Za-z0-9_.])not\\s+$target")
            val rNot = replaceCode(buffer, notGate) { "false" }
            if (rNot != null) {
                totalEdits += rNot
                details.add("not $token → false ×$rNot")
            }

            // 4. gate = false / self.gate = false / { gate = false }
            val assign = Regex(
                "$idBefore($prefix$esc$idAfter)(\\s*=\\s*)false$idAfter"
            )
            val rAssign = replaceCode(buffer, assign) { m ->
                m.groupValues[1] + m.groupValues[2] + "true"
            }
            if (rAssign != null) {
                totalEdits += rAssign
                details.add("$token = false → true ×$rAssign")
            }

            if (details.isNotEmpty()) {
                applied[token.lowercase(Locale.US)] = details
            }
        }

        return TextResult(buffer.text, applied, totalEdits)
    }

    private fun replaceCode(
        buffer: CodeBuffer,
        regex: Regex,
        replacement: (MatchResult) -> String
    ): Int? {
        val matches = regex.findAll(buffer.masked).toList()
        if (matches.isEmpty()) return null
        val edits = ArrayList<Edit>()
        for (m in matches) {
            val start = m.range.first
            val end = m.range.last + 1
            if (start < 0 || end <= start) continue
            val repl = replacement(m)
            if (buffer.text.substring(start, end) != repl) {
                edits.add(Edit(start, end, repl))
            }
        }
        if (edits.isEmpty()) return null
        val count = buffer.apply(edits)
        return if (count == 0) null else count
    }

    /** Matches a plain Lua identifier (the only token shape the scanner emits). */
    private val LUA_TOKEN = Regex("^[A-Za-z_][A-Za-z0-9_]*$")

    /**
     * Replaces comments and string literals with [MASK_CHAR] so regexes can
     * only ever match code. Unterminated constructs mask to the end of text.
     */
    private fun maskedSource(text: String): String {
        val n = text.length
        val out = StringBuilder(n)
        var i = 0
        while (i < n) {
            val c = text[i]
            // Comment: long bracket comment or line comment.
            if (c == '-' && i + 1 < n && text[i + 1] == '-') {
                val level = longBracketLevel(text, i + 2)
                if (level != null) {
                    val end = longBracketEnd(text, i + 2, level)
                    maskRange(out, text, i, end)
                    i = end
                } else {
                    val start = i
                    i += 2
                    while (i < n && text[i] != '\n' && text[i] != '\r') i++
                    maskRange(out, text, start, i)
                }
                continue
            }
            // Long string literal: [[ ... ]] / [=[ ... ]=].
            if (c == '[') {
                val level = longBracketLevel(text, i)
                if (level != null) {
                    val end = longBracketEnd(text, i, level)
                    maskRange(out, text, i, end)
                    i = end
                    continue
                }
            }
            // Short string literal: "..." or '...' with backslash escapes.
            if (c == '"' || c == '\'') {
                val start = i
                i++
                while (i < n) {
                    val ch = text[i]
                    if (ch == '\\' && i + 1 < n) {
                        // Line continuation inside the string: \<LF> and
                        // \<CRLF> do not terminate it — skip the whole
                        // sequence so the mask stays aligned with the string.
                        i += if (text[i + 1] == '\r' && i + 2 < n && text[i + 2] == '\n') 3 else 2
                        continue
                    }
                    if (ch == c) {
                        i++
                        break
                    }
                    if (ch == '\n' || ch == '\r') break
                    i++
                }
                maskRange(out, text, start, i)
                continue
            }
            out.append(c)
            i++
        }
        return out.toString()
    }

    private fun maskRange(out: StringBuilder, text: String, start: Int, end: Int) {
        for (k in start until end) {
            val ch = text[k]
            // Keep newlines so line-oriented context stays readable; mask the rest.
            out.append(if (ch == '\n' || ch == '\r') ch else MASK_CHAR)
        }
    }

    /** Returns the bracket level when text[i] opens a Lua long bracket (`[`, `=`*, `[`). */
    private fun longBracketLevel(text: String, i: Int): Int? {
        if (i >= text.length || text[i] != '[') return null
        var j = i + 1
        while (j < text.length && text[j] == '=') j++
        if (j < text.length && text[j] == '[') return j - i - 1
        return null
    }

    /** Returns the index just past the closing bracket, or text.length when unclosed. */
    private fun longBracketEnd(text: String, start: Int, level: Int): Int {
        val close = "]" + "=".repeat(level) + "]"
        val from = start + level + 2
        val idx = text.indexOf(close, from)
        return if (idx < 0) text.length else idx + close.length
    }
}
