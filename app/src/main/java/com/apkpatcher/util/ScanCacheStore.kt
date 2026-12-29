package com.apkpatcher.util

import com.apkpatcher.analyzer.AnalysisResult
import java.io.File

/**
 * On-disk incremental-rescan cache files: one JSON document per
 * ScanCacheKey, bounded to the newest three entries. Extracted from
 * ScannerViewModel (god-file split).
 */
object ScanCacheStore {

fun load(dir: java.io.File, key: String): List<AnalysisResult>? {
    val file = File(dir, "$key.json")
    if (!file.isFile) return null
    return try {
        AppJson.decodeOrNull<List<AnalysisResult>>(file.readText(Charsets.UTF_8))
            ?.map {
                it.copy(
                    steps = it.steps.orEmpty(),
                    evidence = it.evidence.orEmpty(),
                    scoreBreakdown = it.scoreBreakdown.orEmpty(),
                    callerSignatures = it.callerSignatures.orEmpty()
                )
            }
    } catch (_: Throwable) {
        null
    }
}

fun save(dir: java.io.File, key: String, findings: List<AnalysisResult>) {
    try {
        val cacheDir = dir
        File(cacheDir, "$key.json").writeText(AppJson.encode(findings), Charsets.UTF_8)
        // Keep the cache bounded: newest three entries only.
        val files = cacheDir.listFiles { f -> f.isFile && f.name.endsWith(".json") }
            ?.sortedByDescending { it.lastModified() }
            .orEmpty()
        files.drop(3).forEach { it.delete() }
    } catch (_: Throwable) {
        // Cache is best-effort; never fail a scan over it.
    }
}
}
