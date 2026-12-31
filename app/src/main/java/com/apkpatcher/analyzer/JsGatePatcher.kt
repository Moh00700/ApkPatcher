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

    private val REGEX_PREFIX_KEYWORDS = setOf(
        "return", "throw", "case", "delete", "void", "typeof", "instanceof",
        "in", "of", "new", "yield", "await", "else", "do"
    )

    /** Keywords whose parenthesised head may be followed by a regex literal. */
    private val CONTROL_PAREN_KEYWORDS = setOf("if", "for", "while", "with", "catch", "switch")

    private data class StringLiteral(val start: Int, val end: Int)

    private data class Edit(val start: Int, val end: Int, val replacement: String)

    private data class Lexed(
        val mask: BooleanArray,
        val strings: List<StringLiteral>
    )

    /**
     * Mutable code view: source text, a code-position mask (false inside
     * strings/comments/regexes/templates), and the same-length masked string
     * used for pattern matching. Edits are spliced into all three together so
     * the bundle is lexed once instead of once per token pattern.
     */
    private class CodeBuffer(
        var text: String,
        var mask: BooleanArray,
        val strings: MutableList<StringLiteral>
    ) {
        var masked: String = maskedString(text, mask)

        /** Applies code-only edits and returns how many were actually applied. */
        fun apply(edits: List<Edit>): Int {
            val sorted = edits.sortedBy { it.start }
            val applied = ArrayList<Edit>(sorted.size)
            var cursor = 0
            for (edit in sorted) {
                if (edit.start < cursor || edit.end < edit.start || edit.end > text.length) continue
                applied.add(edit)
                cursor = edit.end
            }
            if (applied.isEmpty()) return 0

            val added = applied.sumOf { it.replacement.length - (it.end - it.start) }
            val textOut = StringBuilder(text.length + added)
            val maskedOut = StringBuilder(masked.length + added)
            val maskOut = BooleanArray(mask.size + added)
            var oldPos = 0
            var newPos = 0
            for (edit in applied) {
                val segment = edit.start - oldPos
                if (segment > 0) {
                    textOut.append(text, oldPos, edit.start)
                    maskedOut.append(masked, oldPos, edit.start)
                    System.arraycopy(mask, oldPos, maskOut, newPos, segment)
                    newPos += segment
                    oldPos += segment
                }
                textOut.append(edit.replacement)
                maskedOut.append(edit.replacement)
                val replEnd = newPos + edit.replacement.length
                maskOut.fill(true, newPos, replEnd)
                newPos = replEnd
                oldPos = edit.end
            }
            if (oldPos < text.length) {
                textOut.append(text, oldPos, text.length)
                maskedOut.append(masked, oldPos, masked.length)
                System.arraycopy(mask, oldPos, maskOut, newPos, mask.size - oldPos)
            }

            // Code edits never overlap string literals; shift the literals
            // that come after each edit so later property-key passes keep
            // pointing at the right source positions.
            if (strings.isNotEmpty()) {
                var editIndex = 0
                var shift = 0
                for (i in strings.indices) {
                    val literal = strings[i]
                    while (editIndex < applied.size && applied[editIndex].end <= literal.start) {
                        val e = applied[editIndex]
                        shift += e.replacement.length - (e.end - e.start)
                        editIndex++
                    }
                    if (shift != 0) {
                        strings[i] = StringLiteral(literal.start + shift, literal.end + shift)
                    }
                }
            }

            text = textOut.toString()
            masked = maskedOut.toString()
            mask = maskOut
            return applied.size
        }
    }

    fun rewrite(text: String, tokens: Collection<String>): TextResult {
        if (text.isEmpty()) return TextResult(text, emptyMap(), 0)
        val lexed = lex(text)
        val buffer = CodeBuffer(text, lexed.mask, lexed.strings.toMutableList())
        val applied = LinkedHashMap<String, List<String>>()
        var totalEdits = 0

        val unique = tokens
            .filter { it.isNotBlank() }
            .distinctBy { it.lowercase(Locale.US) }

        for (token in unique) {
            val esc = Regex.escape(token)
            val after = "(?![A-Za-z0-9_$])"
            // Member chain prefix: `this.`, `obj.`, `state.user.`, and
            // call-bearing chains like `JSON.parse(x).` / `store.get().`
            // (call segments are simple non-nested argument lists on the
            // masked text, where string contents cannot contain ')').
            val memberChain = "[A-Za-z_$][A-Za-z0-9_$]*(?:\\s*\\.\\s*[A-Za-z_$][A-Za-z0-9_$]*|\\s*\\([^)]*\\))*"
            val thisId = "(?:$memberChain\\s*\\.\\s*)?$esc$after"
            val details = ArrayList<String>()

            // 1. if (!gate) / if (!this.gate())
            val negIf = Regex(
                "(?<![A-Za-z0-9_$])if\\s*\\(\\s*!\\s*$thisId" +
                    "(?:\\s*\\(\\s*\\))?\\s*\\)"
            )
            val r1 = replaceCode(buffer, negIf) { "if (false)" }
            if (r1 != null) {
                totalEdits += r1.second
                details.add("if (!$token) → if (false) ×${r1.second}")
            }

            // 2. if (gate) / if (this.gate())
            val plainIf = Regex(
                "(?<![A-Za-z0-9_$])if\\s*\\(\\s*$thisId" +
                    "(?:\\s*\\(\\s*\\))?\\s*\\)"
            )
            val r2 = replaceCode(buffer, plainIf) { "if (true)" }
            if (r2 != null) {
                totalEdits += r2.second
                details.add("if ($token) → if (true) ×${r2.second}")
            }

            // 3. if (gate === false) / if (gate == false) / minified !1 forms
            val falseCmp = Regex(
                "(?<![A-Za-z0-9_$])if\\s*\\(\\s*$thisId(?:\\s*\\(\\s*\\))?\\s*===?\\s*(?:false|!1)\\s*\\)"
            )
            val r3 = replaceCode(buffer, falseCmp) { "if (false)" }
            if (r3 != null) {
                totalEdits += r3.second
                details.add("if ($token === false/!1) → if (false) ×${r3.second}")
            }

            // 4. if (gate === true) / if (gate == true) / minified !0 forms
            val trueCmp = Regex(
                "(?<![A-Za-z0-9_$])if\\s*\\(\\s*$thisId(?:\\s*\\(\\s*\\))?\\s*===?\\s*(?:true|!0)\\s*\\)"
            )
            val r4 = replaceCode(buffer, trueCmp) { "if (true)" }
            if (r4 != null) {
                totalEdits += r4.second
                details.add("if ($token === true/!0) → if (true) ×${r4.second}")
            }

            // 5. gate = false / gate = !1 (including this.gate and obj.gate).
            // The (?<![!]) before '=' keeps != comparisons from matching as
            // assignments (gate != !1 must not become gate = true).
            val assign = Regex(
                "(?<![A-Za-z0-9_$])((?:$memberChain\\s*\\.\\s*)?$esc$after\\s*)(?<![!])=(?!=)(\\s*)(?:false|!1)$after"
            )
            val r5 = replaceCode(buffer, assign) { m ->
                m.groupValues[1] + "=" + m.groupValues[2] + "true"
            }
            if (r5 != null) {
                totalEdits += r5.second
                details.add("$token = false/!1 → true ×${r5.second}")
            }

            // 6. { gate: false } / { gate: !1 } (unquoted property key)
            val prop = Regex("([{,]\\s*$esc$after\\s*:\\s*)(?:false|!1)$after")
            val r6 = replaceCode(buffer, prop) { m -> m.groupValues[1] + "true" }
            if (r6 != null) {
                totalEdits += r6.second
                details.add("$token: false/!1 → true ×${r6.second}")
            }

            // 7a. Reversed comparisons: if (!1 === gate) / if (true == gate) ...
            val falseRev = Regex(
                "(?<![A-Za-z0-9_$])if\\s*\\(\\s*(?:false|!1)\\s*===?\\s*$thisId(?:\\s*\\(\\s*\\))?\\s*\\)"
            )
            val r7a = replaceCode(buffer, falseRev) { "if (false)" }
            if (r7a != null) {
                totalEdits += r7a.second
                details.add("if (false/!1 === $token) → if (false) ×${r7a.second}")
            }
            val trueRev = Regex(
                "(?<![A-Za-z0-9_$])if\\s*\\(\\s*(?:true|!0)\\s*===?\\s*$thisId(?:\\s*\\(\\s*\\))?\\s*\\)"
            )
            val r7b = replaceCode(buffer, trueRev) { "if (true)" }
            if (r7b != null) {
                totalEdits += r7b.second
                details.add("if (true/!0 === $token) → if (true) ×${r7b.second}")
            }

            // 7b. Negated comparisons: if (gate !== !1) -> if (true), if (gate != true) -> if (false)
            val negFalseCmp = Regex(
                "(?<![A-Za-z0-9_$])if\\s*\\(\\s*$thisId(?:\\s*\\(\\s*\\))?\\s*!==?\\s*(?:false|!1)\\s*\\)"
            )
            val r7c = replaceCode(buffer, negFalseCmp) { "if (true)" }
            if (r7c != null) {
                totalEdits += r7c.second
                details.add("if ($token !== false/!1) → if (true) ×${r7c.second}")
            }
            val negTrueCmp = Regex(
                "(?<![A-Za-z0-9_$])if\\s*\\(\\s*$thisId(?:\\s*\\(\\s*\\))?\\s*!==?\\s*(?:true|!0)\\s*\\)"
            )
            val r7d = replaceCode(buffer, negTrueCmp) { "if (false)" }
            if (r7d != null) {
                totalEdits += r7d.second
                details.add("if ($token !== true/!0) → if (false) ×${r7d.second}")
            }

            // 7c. Ternary assignments: gate = cond ? !0 : !1 (and true/false forms).
            // Only the false branch literal is flipped, making the gate true either way.
            val ternaryTrueFirst = Regex(
                "(?<![A-Za-z0-9_$])((?:$memberChain\\s*\\.\\s*)?$esc$after\\s*(?<![!])=(?!=)\\s*)([^;{}]*?\\?\\s*)(true|!0)(\\s*:\\s*)(?:false|!1)$after"
            )
            val r7e = replaceCode(buffer, ternaryTrueFirst) { m ->
                m.groupValues[1] + m.groupValues[2] + m.groupValues[3] + m.groupValues[4] + "true"
            }
            if (r7e != null) {
                totalEdits += r7e.second
                details.add("$token = cond ? true : false/!1 → both true ×${r7e.second}")
            }
            val ternaryFalseFirst = Regex(
                "(?<![A-Za-z0-9_$])((?:$memberChain\\s*\\.\\s*)?$esc$after\\s*(?<![!])=(?!=)\\s*)([^;{}]*?\\?\\s*)(?:false|!1)(\\s*:\\s*)(true|!0)$after"
            )
            val r7f = replaceCode(buffer, ternaryFalseFirst) { m ->
                m.groupValues[1] + m.groupValues[2] + "true" + m.groupValues[3] + m.groupValues[4]
            }
            if (r7f != null) {
                totalEdits += r7f.second
                details.add("$token = cond ? false/!1 : true → both true ×${r7f.second}")
            }

            // 7. { "gate": false } / { 'gate': false }
            val r7 = replaceQuotedProperties(buffer, token)
            if (r7 != null) {
                totalEdits += r7.second
                details.add("'$token': false → true ×${r7.second}")
            }

            // 8. Feature-flag / remote-config lookups by string key:
            // flags.getBoolean("gate", false) -> true (whole call).
            // Runs last: its edits span the quoted key literal, which
            // would stale the lexed string ranges for earlier passes.
            val r8 = replaceFlagLookups(buffer, token)
            if (r8 != null) {
                totalEdits += r8.second
                details.add("flag lookup for $token → true ×${r8.second}")
            }

            if (details.isNotEmpty()) {
                applied[token.lowercase(Locale.US)] = details
            }
        }

        return TextResult(buffer.text, applied, totalEdits)
    }

    /**
     * Applies one regex to lexically code-only text. Non-code characters are
     * replaced by a placeholder that cannot match `\s` or token patterns, so a
     * match can never span a comment, string, template or regex literal.
     */
    private fun replaceCode(
        buffer: CodeBuffer,
        regex: Regex,
        replacement: (MatchResult) -> String
    ): Pair<String, Int>? {
        val matches = regex.findAll(buffer.masked).toList()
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
            if (buffer.text.substring(start, end) != repl) {
                edits.add(Edit(start, end, repl))
            }
        }
        if (edits.isEmpty()) return null
        val count = buffer.apply(edits)
        if (count == 0) return null
        return buffer.text to count
    }

    /**
     * Rewrites `{ "isPremium": false }` / `{ 'isPremium': false }` without
     * unmasking the quoted key for the general patterns. Only a quoted string
     * that is in property-key position (after `{` or `,`, followed by `:`) is
     * considered, so a ternary like `cond ? "isPremium" : false` stays intact.
     */
    private fun replaceQuotedProperties(buffer: CodeBuffer, token: String): Pair<String, Int>? {
        if (buffer.strings.isEmpty()) return null
        val text = buffer.text
        val mask = buffer.mask
        val wanted = token.lowercase(Locale.US)
        val edits = ArrayList<Edit>()

        for (literal in buffer.strings) {
            if (literal.end - literal.start < 2) continue
            val quote = text[literal.start]
            if ((quote != '\'' && quote != '"') || text[literal.end - 1] != quote) continue
            val inner = text.substring(literal.start + 1, literal.end - 1)
            if (inner.indexOf('\\') >= 0) continue
            if (inner.lowercase(Locale.US) != wanted) continue

            // Property key must follow `{` or `,` (not a ternary `?`, label, etc.).
            var prev = literal.start - 1
            while (prev >= 0 && mask[prev] && text[prev].isWhitespace()) prev--
            if (prev < 0 || !mask[prev]) continue
            if (text[prev] != '{' && text[prev] != ',') continue

            var p = skipCodeWhitespace(text, mask, literal.end)
            if (p >= text.length || !mask[p] || text[p] != ':') continue
            if (p + 1 < text.length && text[p + 1] == ':') continue
            p = skipCodeWhitespace(text, mask, p + 1)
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
                if (!mask[p + i]) {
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
        val count = buffer.apply(edits)
        if (count == 0) return null
        return buffer.text to count
    }

    private val FLAG_LOOKUP_METHODS = setOf(
        "getBoolean", "getFlag", "getFeatureFlag", "isEnabled", "isFeatureEnabled",
        "checkGate", "hasFeatureFlag", "boolVariation"
    )

    /**
     * Rewrites feature-flag / remote-config boolean lookups keyed by the
     * gate token — `flags.getBoolean("is_premium", false)` → `true` —
     * by replacing the whole call (simple dotted receiver only) with the
     * literal `true`. The token lives inside a string literal, so this
     * works from the lexed string ranges like [replaceQuotedProperties].
     */
    private fun replaceFlagLookups(buffer: CodeBuffer, token: String): Pair<String, Int>? {
        if (buffer.strings.isEmpty()) return null
        val text = buffer.text
        val mask = buffer.mask
        val edits = ArrayList<Edit>()

        for (literal in buffer.strings) {
            if (literal.end - literal.start < 2) continue
            val quote = text[literal.start]
            if ((quote != '\'' && quote != '"') || text[literal.end - 1] != quote) continue
            val inner = text.substring(literal.start + 1, literal.end - 1)
            if (inner.indexOf('\\') >= 0 || inner != token) continue

            // '(' immediately before the literal (modulo code whitespace).
            var p = literal.start - 1
            while (p >= 0 && mask[p] && text[p].isWhitespace()) p--
            if (p < 0 || !mask[p] || text[p] != '(') continue
            val openParen = p

            // Method name ending just before '('.
            var nameEnd = p - 1
            while (nameEnd >= 0 && mask[nameEnd] && text[nameEnd].isWhitespace()) nameEnd--
            var nameStart = nameEnd
            while (nameStart >= 0 && mask[nameStart] && isIdentifierPart(text[nameStart])) nameStart--
            nameStart++
            if (nameStart > nameEnd) continue
            if (text.substring(nameStart, nameEnd + 1) !in FLAG_LOOKUP_METHODS) continue

            // Receiver: scan a dotted identifier chain backwards from the
            // method name (bare calls have none). Anything more complex
            // (call results, subscripts) is left alone below.
            var receiverStart = nameStart
            while (true) {
                var q = receiverStart - 1
                while (q >= 0 && mask[q] && text[q].isWhitespace()) q--
                if (q < 0 || !mask[q] || text[q] != '.') break
                var segEnd = q - 1
                while (segEnd >= 0 && mask[segEnd] && text[segEnd].isWhitespace()) segEnd--
                if (segEnd >= 0 && text[segEnd] == '?') {
                    segEnd--
                    while (segEnd >= 0 && mask[segEnd] && text[segEnd].isWhitespace()) segEnd--
                }
                var segStart = segEnd
                while (segStart >= 0 && mask[segStart] && isIdentifierPart(text[segStart])) segStart--
                segStart++
                if (segStart > segEnd) break
                receiverStart = segStart
            }
            // If a '.' still precedes the receiver, it was a call/other
            // expression we did not fully scan — replacing would corrupt it.
            var pre = receiverStart - 1
            while (pre >= 0 && mask[pre] && text[pre].isWhitespace()) pre--
            if (pre >= 0 && mask[pre] && (text[pre] == '.' || text[pre] == '?')) continue

            // Matching ')' for the lookup call (code chars only).
            var depth = 0
            var close = -1
            var k = openParen
            while (k < text.length) {
                if (mask[k]) {
                    when (text[k]) {
                        '(' -> depth++
                        ')' -> {
                            depth--
                            if (depth == 0) {
                                close = k
                                break
                            }
                        }
                    }
                }
                k++
            }
            if (close < 0) continue
            edits.add(Edit(receiverStart, close + 1, "true"))
        }

        if (edits.isEmpty()) return null
        val count = buffer.apply(edits)
        if (count == 0) return null
        return buffer.text to count
    }

    private fun skipCodeWhitespace(text: String, mask: BooleanArray, from: Int): Int {
        var p = from
        while (p < text.length && mask[p] && text[p].isWhitespace()) p++
        return p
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
        // Stack of '(' kinds: true when the paren belongs to a control-flow
        // head (if/for/while/with/catch/switch), after whose ')' a regex
        // literal may start a statement; false for grouping/call parens,
        // after whose ')' a '/' is division.
        val parenStack = ArrayList<Boolean>()
        var lastWord = ""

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
                lastWord = ""
                continue
            }

            // Template literal: mask the whole literal/expression conservatively.
            if (c == '`') {
                val start = i
                i = templateEnd(text, i)
                for (k in start until i) mask[k] = false
                canStartRegex = false
                lastWord = ""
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
                lastWord = ""
                continue
            }

            // Identifier / keyword.
            if (isIdentifierStart(c)) {
                val start = i
                i++
                while (i < n && isIdentifierPart(text[i])) i++
                val word = text.substring(start, i)
                lastWord = word
                canStartRegex = REGEX_PREFIX_KEYWORDS.contains(word)
                continue
            }

            // Number literal.
            if (c.isDigit()) {
                i++
                while (i < n && (isIdentifierPart(text[i]) || text[i] == '.')) i++
                canStartRegex = false
                lastWord = ""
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
                ')' -> if (parenStack.isNotEmpty()) {
                    parenStack.removeAt(parenStack.lastIndex)
                } else {
                    false
                }
                '(' -> {
                    parenStack.add(lastWord in CONTROL_PAREN_KEYWORDS)
                    true
                }
                ']', '.' -> false
                else -> true
            }
            lastWord = ""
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

private const val MASK_CHAR = '\u0001'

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
        chars[i] = if (mask[i]) text[i] else '\u0001'
    }
    return String(chars)
}
