package com.apkpatcher.analyzer

import java.util.Locale

/**
 * Safe, minimal text rewrites for plain-JavaScript premium gates.
 *
 * Only local boolean guards are touched:
 *  - `isPremium = false`  -> `isPremium = true`
 *  - `{ isPremium: false }` / `{ "isPremium": false }` -> `... true`
 *  - `if (!isPremium)`    -> `if (false)`  (takes the non-locked branch)
 *  - `if (isPremium)`     -> `if (true)`
 *  - `if (isPremium === false)` -> `if (false)`
 *  - `if (isPremium === true)`  -> `if (true)`
 *  - minified literals are treated alike: `gate = !1`, `{gate: !1}` and
 *    `if (gate === !1)` / `if (gate === !0)` rewrite exactly like their
 *    `false` / `true` forms above.
 *  - reversed comparisons (`if (!1 === gate)`) and negated comparisons
 *    (`if (gate !== !1)`, `if (gate != true)`) collapse the same way, and
 *    ternary assignments (`gate = cond ? !0 : !1`) have their false branch
 *    flipped to true so the gate is open either way.
 *
 * The tokenizer masks comments, string literals, template literals and regex
 * literals before matching so text inside them is never rewritten. Quoted
 * object-literal keys are handled separately using the lexed string ranges.
 * Nothing else is modified. Hermes bytecode is handled manually by the caller.
 */
object JsGatePatcher {
    data class TextResult(
        val text: String,
        val applied: Map<String, List<String>>,
        val edits: Int
    )

    private const val MASK_CHAR = '\u0001'

    private val REGEX_PREFIX_KEYWORDS = setOf(
        "return", "throw", "case", "delete", "void", "typeof", "instanceof",
        "in", "of", "new", "yield", "await", "else", "do"
    )

    private data class StringLiteral(val start: Int, val end: Int)

    private data class Lexed(
        val mask: BooleanArray,
        val strings: List<StringLiteral>
    )

    fun rewrite(text: String, tokens: Collection<String>): TextResult {
        if (text.isEmpty()) return TextResult(text, emptyMap(), 0)
        var out = text
        val applied = LinkedHashMap<String, List<String>>()
        var totalEdits = 0

        val unique = tokens
            .filter { it.isNotBlank() }
            .distinctBy { it.lowercase(Locale.US) }

        for (token in unique) {
            val esc = Regex.escape(token)
            val after = "(?![A-Za-z0-9_$])"
            val thisId = "(?:this\\s*\\.\\s*)?$esc$after"
            val details = ArrayList<String>()

            // 1. if (!gate) / if (!this.gate())
            val negIf = Regex(
                "(?<![A-Za-z0-9_$])if\\s*\\(\\s*!\\s*$thisId" +
                    "(?:\\s*\\(\\s*\\))?\\s*\\)"
            )
            val r1 = replaceCode(out, negIf) { "if (false)" }
            if (r1 != null) {
                out = r1.first
                totalEdits += r1.second
                details.add("if (!$token) → if (false) ×${r1.second}")
            }

            // 2. if (gate) / if (this.gate())
            val plainIf = Regex(
                "(?<![A-Za-z0-9_$])if\\s*\\(\\s*$thisId" +
                    "(?:\\s*\\(\\s*\\))?\\s*\\)"
            )
            val r2 = replaceCode(out, plainIf) { "if (true)" }
            if (r2 != null) {
                out = r2.first
                totalEdits += r2.second
                details.add("if ($token) → if (true) ×${r2.second}")
            }

            // 3. if (gate === false) / if (gate == false) / minified !1 forms
            val falseCmp = Regex(
                "(?<![A-Za-z0-9_$])if\\s*\\(\\s*$thisId(?:\\s*\\(\\s*\\))?\\s*===?\\s*(?:false|!1)\\s*\\)"
            )
            val r3 = replaceCode(out, falseCmp) { "if (false)" }
            if (r3 != null) {
                out = r3.first
                totalEdits += r3.second
                details.add("if ($token === false/!1) → if (false) ×${r3.second}")
            }

            // 4. if (gate === true) / if (gate == true) / minified !0 forms
            val trueCmp = Regex(
                "(?<![A-Za-z0-9_$])if\\s*\\(\\s*$thisId(?:\\s*\\(\\s*\\))?\\s*===?\\s*(?:true|!0)\\s*\\)"
            )
            val r4 = replaceCode(out, trueCmp) { "if (true)" }
            if (r4 != null) {
                out = r4.first
                totalEdits += r4.second
                details.add("if ($token === true/!0) → if (true) ×${r4.second}")
            }

            // 5. gate = false / gate = !1 (including this.gate and obj.gate).
            // The (?<![!]) before '=' keeps != comparisons from matching as
            // assignments (gate != !1 must not become gate = true).
            val assign = Regex(
                "(?<![A-Za-z0-9_$])((?:this\\s*\\.\\s*)?$esc$after\\s*)(?<![!])=(?!=)(\\s*)(?:false|!1)$after"
            )
            val r5 = replaceCode(out, assign) { m ->
                m.groupValues[1] + "=" + m.groupValues[2] + "true"
            }
            if (r5 != null) {
                out = r5.first
                totalEdits += r5.second
                details.add("$token = false/!1 → true ×${r5.second}")
            }

            // 6. { gate: false } / { gate: !1 } (unquoted property key)
            val prop = Regex("([{,]\\s*$esc$after\\s*:\\s*)(?:false|!1)$after")
            val r6 = replaceCode(out, prop) { m -> m.groupValues[1] + "true" }
            if (r6 != null) {
                out = r6.first
                totalEdits += r6.second
                details.add("$token: false/!1 → true ×${r6.second}")
            }

            // 7a. Reversed comparisons: if (!1 === gate) / if (true == gate) ...
            val falseRev = Regex(
                "(?<![A-Za-z0-9_$])if\\s*\\(\\s*(?:false|!1)\\s*===?\\s*$thisId(?:\\s*\\(\\s*\\))?\\s*\\)"
            )
            val r7a = replaceCode(out, falseRev) { "if (false)" }
            if (r7a != null) {
                out = r7a.first
                totalEdits += r7a.second
                details.add("if (false/!1 === $token) → if (false) ×${r7a.second}")
            }
            val trueRev = Regex(
                "(?<![A-Za-z0-9_$])if\\s*\\(\\s*(?:true|!0)\\s*===?\\s*$thisId(?:\\s*\\(\\s*\\))?\\s*\\)"
            )
            val r7b = replaceCode(out, trueRev) { "if (true)" }
            if (r7b != null) {
                out = r7b.first
                totalEdits += r7b.second
                details.add("if (true/!0 === $token) → if (true) ×${r7b.second}")
            }

            // 7b. Negated comparisons: if (gate !== !1) -> if (true), if (gate != true) -> if (false)
            val negFalseCmp = Regex(
                "(?<![A-Za-z0-9_$])if\\s*\\(\\s*$thisId(?:\\s*\\(\\s*\\))?\\s*!==?\\s*(?:false|!1)\\s*\\)"
            )
            val r7c = replaceCode(out, negFalseCmp) { "if (true)" }
            if (r7c != null) {
                out = r7c.first
                totalEdits += r7c.second
                details.add("if ($token !== false/!1) → if (true) ×${r7c.second}")
            }
            val negTrueCmp = Regex(
                "(?<![A-Za-z0-9_$])if\\s*\\(\\s*$thisId(?:\\s*\\(\\s*\\))?\\s*!==?\\s*(?:true|!0)\\s*\\)"
            )
            val r7d = replaceCode(out, negTrueCmp) { "if (false)" }
            if (r7d != null) {
                out = r7d.first
                totalEdits += r7d.second
                details.add("if ($token !== true/!0) → if (false) ×${r7d.second}")
            }

            // 7c. Ternary assignments: gate = cond ? !0 : !1 (and true/false forms).
            // Only the false branch literal is flipped, making the gate true either way.
            val ternaryTrueFirst = Regex(
                "(?<![A-Za-z0-9_$])((?:this\\s*\\.\\s*)?$esc$after\\s*(?<![!])=(?!=)\\s*)([^;{}]*?\\?\\s*)(true|!0)(\\s*:\\s*)(?:false|!1)$after"
            )
            val r7e = replaceCode(out, ternaryTrueFirst) { m ->
                m.groupValues[1] + m.groupValues[2] + m.groupValues[3] + m.groupValues[4] + "true"
            }
            if (r7e != null) {
                out = r7e.first
                totalEdits += r7e.second
                details.add("$token = cond ? true : false/!1 → both true ×${r7e.second}")
            }
            val ternaryFalseFirst = Regex(
                "(?<![A-Za-z0-9_$])((?:this\\s*\\.\\s*)?$esc$after\\s*(?<![!])=(?!=)\\s*)([^;{}]*?\\?\\s*)(?:false|!1)(\\s*:\\s*)(true|!0)$after"
            )
            val r7f = replaceCode(out, ternaryFalseFirst) { m ->
                m.groupValues[1] + m.groupValues[2] + "true" + m.groupValues[3] + m.groupValues[4]
            }
            if (r7f != null) {
                out = r7f.first
                totalEdits += r7f.second
                details.add("$token = cond ? false/!1 : true → both true ×${r7f.second}")
            }

            // 7. { "gate": false } / { 'gate': false }
            val r7 = replaceQuotedProperties(out, token)
            if (r7 != null) {
                out = r7.first
                totalEdits += r7.second
                details.add("'$token': false → true ×${r7.second}")
            }

            if (details.isNotEmpty()) {
                applied[token.lowercase(Locale.US)] = details
            }
        }

        return TextResult(out, applied, totalEdits)
    }

    /**
     * Applies one regex to lexically code-only text. Non-code characters are
     * replaced by a placeholder that cannot match `\s` or token patterns, so a
     * match can never span a comment, string, template or regex literal.
     */
    private fun replaceCode(
        text: String,
        regex: Regex,
        replacement: (MatchResult) -> String
    ): Pair<String, Int>? {
        val lexed = lex(text)
        val masked = maskedString(text, lexed.mask)
        val matches = regex.findAll(masked).toList()
        if (matches.isEmpty()) return null

        val edits = ArrayList<Edit>()
        for (m in matches) {
            val start = m.range.first
            val end = m.range.last + 1
            if (start < 0 || end <= start) continue
            val repl = replacement(m)
            // Replacements rebuilt from masked match groups can contain
            // the mask placeholder where the original had a string/comment;
            // emitting it would corrupt the bundle. Skip those edits.
            if (repl.contains(MASK_CHAR)) continue
            if (text.substring(start, end) != repl) {
                edits.add(Edit(start, end, repl))
            }
        }
        if (edits.isEmpty()) return null
        return applyEdits(text, edits) to edits.size
    }

    /**
     * Rewrites `{ "isPremium": false }` / `{ 'isPremium': false }` without
     * unmasking the quoted key for the general patterns. Only a quoted string
     * that is in property-key position (after `{` or `,`, followed by `:`) is
     * considered, so a ternary like `cond ? "isPremium" : false` stays intact.
     */
    private fun replaceQuotedProperties(text: String, token: String): Pair<String, Int>? {
        val lexed = lex(text)
        if (lexed.strings.isEmpty()) return null
        val wanted = token.lowercase(Locale.US)
        val edits = ArrayList<Edit>()

        for (literal in lexed.strings) {
            if (literal.end - literal.start < 2) continue
            val quote = text[literal.start]
            if ((quote != '\'' && quote != '"') || text[literal.end - 1] != quote) continue
            val inner = text.substring(literal.start + 1, literal.end - 1)
            if (inner.indexOf('\\') >= 0) continue
            if (inner.lowercase(Locale.US) != wanted) continue

            // Property key must follow `{` or `,` (not a ternary `?`, label, etc.).
            var prev = literal.start - 1
            while (prev >= 0 && lexed.mask[prev] && text[prev].isWhitespace()) prev--
            if (prev < 0 || !lexed.mask[prev]) continue
            if (text[prev] != '{' && text[prev] != ',') continue

            var p = skipCodeWhitespace(text, lexed.mask, literal.end)
            if (p >= text.length || !lexed.mask[p] || text[p] != ':') continue
            if (p + 1 < text.length && text[p + 1] == ':') continue
            p = skipCodeWhitespace(text, lexed.mask, p + 1)
            // Literal `false`, or minified `!1` (but not !10 etc.: the digit
            // after !1 must not continue a number literal).
            val literalLength = when {
                text.startsWith("false", p) -> 5
                text.startsWith("!1", p) &&
                    (p + 2 >= text.length || !text[p + 2].isDigit()) -> 2
                else -> continue
            }
            if (p + literalLength > text.length) continue
            var code = true
            for (i in 0 until literalLength) {
                if (!lexed.mask[p + i]) {
                    code = false
                    break
                }
            }
            if (!code) continue
            val after = p + literalLength
            if (after < text.length && isIdentifierPart(text[after])) continue
            edits.add(Edit(p, after, "true"))
        }

        if (edits.isEmpty()) return null
        return applyEdits(text, edits) to edits.size
    }

    private fun skipCodeWhitespace(text: String, mask: BooleanArray, from: Int): Int {
        var p = from
        while (p < text.length && mask[p] && text[p].isWhitespace()) p++
        return p
    }

    private data class Edit(val start: Int, val end: Int, val replacement: String)

    private fun applyEdits(text: String, rawEdits: List<Edit>): String {
        val edits = rawEdits.sortedBy { it.start }
        val sb = StringBuilder(text.length + edits.sumOf { it.replacement.length - (it.end - it.start) })
        var last = 0
        for (e in edits) {
            if (e.start < last) continue
            sb.append(text, last, e.start)
            sb.append(e.replacement)
            last = e.end
        }
        sb.append(text, last, text.length)
        return sb.toString()
    }

    private fun maskedString(text: String, mask: BooleanArray): String {
        var needsMask = false
        for (b in mask) {
            if (!b) {
                needsMask = true
                break
            }
        }
        if (!needsMask) return text
        val chars = CharArray(text.length)
        for (i in text.indices) {
            chars[i] = if (mask[i]) text[i] else MASK_CHAR
        }
        return String(chars)
    }

    /**
     * Marks chars that are JavaScript code. Comments, quoted strings, template
     * literals (including `${}` expressions, conservatively skipped) and regex
     * literals are masked out. The scanner is deliberately small and errs on
     * the side of masking when syntax is ambiguous/unterminated.
     */
    private fun lex(text: String): Lexed {
        val n = text.length
        val mask = BooleanArray(n) { true }
        val strings = ArrayList<StringLiteral>()
        var i = 0
        var canStartRegex = true

        while (i < n) {
            val c = text[i]

            if (c.isWhitespace()) {
                i++
                continue
            }

            // Line comment.
            if (c == '/' && i + 1 < n && text[i + 1] == '/') {
                val start = i
                i += 2
                while (i < n && text[i] != '\n' && text[i] != '\r') i++
                for (k in start until i) mask[k] = false
                continue
            }

            // Block comment.
            if (c == '/' && i + 1 < n && text[i + 1] == '*') {
                val start = i
                i += 2
                while (i + 1 < n && !(text[i] == '*' && text[i + 1] == '/')) i++
                i = if (i + 1 < n) i + 2 else n
                for (k in start until i) mask[k] = false
                continue
            }

            // Single/double quoted string (no template expressions).
            if (c == '\'' || c == '"') {
                val start = i
                i++
                while (i < n) {
                    val ch = text[i]
                    if (ch == '\\' && i + 1 < n) {
                        i += 2
                        continue
                    }
                    if (ch == c) {
                        i++
                        break
                    }
                    if (ch == '\n' || ch == '\r') break
                    i++
                }
                val end = i
                for (k in start until end) mask[k] = false
                strings.add(StringLiteral(start, end))
                canStartRegex = false
                continue
            }

            // Template literal: mask the whole literal/expression conservatively.
            if (c == '`') {
                val start = i
                i = templateEnd(text, i)
                for (k in start until i) mask[k] = false
                canStartRegex = false
                continue
            }

            // Regex literal (heuristic based on previous significant token).
            if (c == '/' && canStartRegex) {
                val start = i
                var j = i + 1
                var inClass = false
                var closed = false
                while (j < n) {
                    val ch = text[j]
                    if (ch == '\\' && j + 1 < n) {
                        j += 2
                        continue
                    }
                    if (ch == '\n' || ch == '\r') break
                    if (ch == '[') {
                        inClass = true
                    } else if (ch == ']' && inClass) {
                        inClass = false
                    } else if (ch == '/' && !inClass) {
                        j++
                        closed = true
                        break
                    }
                    j++
                }
                if (closed) {
                    while (j < n && isIdentifierPart(text[j])) j++
                }
                for (k in start until j) mask[k] = false
                i = j
                canStartRegex = false
                continue
            }

            // Identifier / keyword.
            if (isIdentifierStart(c)) {
                val start = i
                i++
                while (i < n && isIdentifierPart(text[i])) i++
                val word = text.substring(start, i)
                canStartRegex = REGEX_PREFIX_KEYWORDS.contains(word)
                continue
            }

            // Number literal.
            if (c.isDigit()) {
                i++
                while (i < n && (isIdentifierPart(text[i]) || text[i] == '.')) i++
                canStartRegex = false
                continue
            }

            // Division operator (not a regex literal).
            if (c == '/') {
                i++
                canStartRegex = true
                continue
            }

            // Increment/decrement keep an operand on the left.
            if ((c == '+' || c == '-') && i + 1 < n && text[i + 1] == c) {
                i += 2
                canStartRegex = false
                continue
            }

            canStartRegex = when (c) {
                ')', ']', '.' -> false
                else -> true
            }
            i++
        }

        return Lexed(mask, strings)
    }

    private fun templateEnd(text: String, start: Int): Int {
        val n = text.length
        var i = start + 1
        while (i < n) {
            val c = text[i]
            if (c == '\\' && i + 1 < n) {
                i += 2
                continue
            }
            if (c == '`') return i + 1
            if (c == '$' && i + 1 < n && text[i + 1] == '{') {
                i = templateExprEnd(text, i + 2)
                continue
            }
            i++
        }
        return n
    }

    private fun templateExprEnd(text: String, start: Int): Int {
        val n = text.length
        var i = start
        var depth = 1
        while (i < n) {
            val c = text[i]
            if (c == '\'' || c == '"') {
                i++
                while (i < n) {
                    val ch = text[i]
                    if (ch == '\\' && i + 1 < n) {
                        i += 2
                        continue
                    }
                    if (ch == c) {
                        i++
                        break
                    }
                    if (ch == '\n' || ch == '\r') break
                    i++
                }
                continue
            }
            if (c == '`') {
                i = templateEnd(text, i)
                continue
            }
            if (c == '/' && i + 1 < n && text[i + 1] == '/') {
                i += 2
                while (i < n && text[i] != '\n' && text[i] != '\r') i++
                continue
            }
            if (c == '/' && i + 1 < n && text[i + 1] == '*') {
                i += 2
                while (i + 1 < n && !(text[i] == '*' && text[i + 1] == '/')) i++
                i = if (i + 1 < n) i + 2 else n
                continue
            }
            if (c == '{') {
                depth++
                i++
                continue
            }
            if (c == '}') {
                depth--
                i++
                if (depth == 0) return i
                continue
            }
            i++
        }
        return n
    }

    private fun isIdentifierStart(c: Char): Boolean =
        c == '_' || c == '$' || c.isLetter()

    private fun isIdentifierPart(c: Char): Boolean =
        c == '_' || c == '$' || c.isLetterOrDigit() || c.code >= 0x80
}
