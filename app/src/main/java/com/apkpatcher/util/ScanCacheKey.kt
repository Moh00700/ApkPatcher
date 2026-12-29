package com.apkpatcher.util

import java.io.File
import java.security.MessageDigest

/**
 * Incremental rescan cache key: a SHA-256 over the analyzer version,
 * the scan options that change findings, and every bundle file's name
 * and full content hash. Re-scanning the exact same bundle reuses the
 * cached findings instead of re-running the dex/asset/engine passes;
 * any byte change in any split produces a different key.
 */
object ScanCacheKey {
    fun compute(
        files: List<File>,
        analyzerVersion: Int,
        includeThirdParty: Boolean
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update("apkpatcher-scan-cache-v$analyzerVersion".toByteArray(Charsets.UTF_8))
        digest.update(if (includeThirdParty) byteArrayOf(1) else byteArrayOf(0))
        val buffer = ByteArray(64 * 1024)
        for (file in files.sortedBy { it.name }) {
            digest.update(file.name.toByteArray(Charsets.UTF_8))
            val fileDigest = MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    fileDigest.update(buffer, 0, read)
                }
            }
            digest.update(fileDigest.digest())
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}
