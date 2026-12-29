package com.apkpatcher.ui

import com.apkpatcher.util.AppJson
import kotlinx.serialization.Serializable

/** Minimal shape of the GitHub latest-release API response we consume. */
@Serializable
data class GitHubRelease(
    val tag_name: String? = null,
    val html_url: String? = null,
    val name: String? = null
)

/** A newer ApkPatcher release than the running version. */
data class AvailableUpdate(
    val version: String,
    val url: String?
)

/**
 * Compares dotted version strings ("1.10.2" > "1.9.9") segment by
 * segment, ignoring a leading "v" and non-numeric suffixes per segment.
 * Returns a positive number when [a] is newer than [b].
 */
fun compareVersions(a: String, b: String): Int {
    fun segments(v: String): List<Int> =
        v.trim().removePrefix("v").removePrefix("V")
            .split('.', '-', '_')
            .map { seg -> seg.takeWhile { it.isDigit() }.toIntOrNull() ?: 0 }
    val sa = segments(a)
    val sb = segments(b)
    val len = maxOf(sa.size, sb.size)
    for (i in 0 until len) {
        val x = sa.getOrElse(i) { 0 }
        val y = sb.getOrElse(i) { 0 }
        if (x != y) return x.compareTo(y)
    }
    return 0
}

/** True when [remote] (latest release tag) is newer than [current]. */
fun isNewerVersion(remote: String?, current: String?): Boolean {
    if (remote.isNullOrBlank() || current.isNullOrBlank()) return false
    return compareVersions(remote, current) > 0
}

/**
 * Parses a GitHub latest-release JSON body into an [AvailableUpdate]
 * when its tag is newer than [currentVersion]; null otherwise
 * (including malformed JSON).
 */
fun parseLatestRelease(json: String, currentVersion: String): AvailableUpdate? {
    val release = AppJson.decodeOrNull<GitHubRelease>(json) ?: return null
    val tag = release.tag_name?.trim().orEmpty()
    if (tag.isEmpty() || !isNewerVersion(tag, currentVersion)) return null
    // Only ever offer links into this repo's own release pages; a
    // malformed or hostile payload must not get a clickable URL.
    val safeUrl = release.html_url?.takeIf {
        it.startsWith("https://github.com/Moh00700/ApkPatcher/releases/")
    }
    return AvailableUpdate(
        version = tag.removePrefix("v").removePrefix("V"),
        url = safeUrl
    )
}
