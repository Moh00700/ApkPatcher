package com.apkpatcher.ui

/** Kind of one line in a unified before/after listing. */
enum class PatchDiffLineKind { ADDED, REMOVED, UNCHANGED }

/** Syntax-highlighting language for diff listings. */
enum class DiffLanguage { SMALI, JAVASCRIPT, LUA, IL }

/** Maps a PlannedPatch className ("JavaScript", ".NET IL", "Lua", ...) to a diff language. */
fun diffLanguageForClassName(className: String): DiffLanguage = when {
    className.contains(".NET", ignoreCase = true) -> DiffLanguage.IL
    className.contains("Lua", ignoreCase = true) -> DiffLanguage.LUA
    className.contains("JavaScript", ignoreCase = true) ||
        className.equals("JS", ignoreCase = true) -> DiffLanguage.JAVASCRIPT
    else -> DiffLanguage.SMALI
}

/** One unified-diff line of a patch preview (instruction listing). */
data class PatchDiffLine(
    val kind: PatchDiffLineKind,
    val text: String
)

/**
 * Computes a unified line diff between two short instruction listings
 * (as produced by the patcher's preview) using an LCS dynamic program.
 * Listings are capped at ~12 lines by the preview generator, so the
 * quadratic table is trivially small here.
 */
fun patchDiffLines(before: String, after: String): List<PatchDiffLine> {
    val a = before.lineSequence().toList()
    val b = after.lineSequence().toList()
    if (a.isEmpty() && b.isEmpty()) return emptyList()
    val rows = a.size + 1
    val cols = b.size + 1
    val lcs = Array(rows) { IntArray(cols) }
    for (i in a.indices.reversed()) {
        for (j in b.indices.reversed()) {
            lcs[i][j] = if (a[i] == b[j]) {
                lcs[i + 1][j + 1] + 1
            } else {
                maxOf(lcs[i + 1][j], lcs[i][j + 1])
            }
        }
    }
    val out = ArrayList<PatchDiffLine>(a.size + b.size)
    var i = 0
    var j = 0
    while (i < a.size && j < b.size) {
        when {
            a[i] == b[j] -> {
                out.add(PatchDiffLine(PatchDiffLineKind.UNCHANGED, a[i]))
                i++; j++
            }
            lcs[i + 1][j] >= lcs[i][j + 1] -> {
                out.add(PatchDiffLine(PatchDiffLineKind.REMOVED, a[i]))
                i++
            }
            else -> {
                out.add(PatchDiffLine(PatchDiffLineKind.ADDED, b[j]))
                j++
            }
        }
    }
    while (i < a.size) {
        out.add(PatchDiffLine(PatchDiffLineKind.REMOVED, a[i]))
        i++
    }
    while (j < b.size) {
        out.add(PatchDiffLine(PatchDiffLineKind.ADDED, b[j]))
        j++
    }
    return out
}
