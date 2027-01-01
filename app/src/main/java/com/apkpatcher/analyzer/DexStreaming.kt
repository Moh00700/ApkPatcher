package com.apkpatcher.analyzer

import android.util.Log
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.DexFile
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.ZipFile

/**
 * Upper bound for one decompressed .dex entry. Real dex files are far
 * smaller (the format's 64K method-reference limit keeps production dex
 * content bounded); anything past this is a zip bomb or corrupt archive
 * and is skipped without decompressing it.
 */
internal const val MAX_DEX_ENTRY_BYTES = 256L * 1024 * 1024

/** Upper bound on dex entries inspected per APK (multi-dex uses a handful). */
internal const val MAX_DEX_ENTRIES = 128

/**
 * Streams an APK's dex entries one at a time: decompresses and parses a
 * single .dex, invokes [block], then releases it before moving to the
 * next — instead of DexFileFactory.loadDexContainer, which materializes
 * every dex in the container at once. Entries are visited in dex-number
 * order (classes.dex, classes2.dex, …). Entries declaring more than
 * [MAX_DEX_ENTRY_BYTES] decompressed bytes (zip bombs) and entries that
 * fail to parse are skipped with a log line; an exception thrown by
 * [block] for one entry is logged and iteration continues with the next.
 *
 * [block] returns true to stop iterating early (e.g. a search that found
 * its match).
 */
internal fun forEachDexEntry(
    apk: File,
    tag: String,
    opcodes: Opcodes = Opcodes.getDefault(),
    block: (DexFile) -> Boolean
) {
    val zip = try {
        ZipFile(apk)
    } catch (e: Exception) {
        Log.w(tag, "Could not open ${apk.name}; dex scan skipped", e)
        return
    }
    zip.use {
        val dexEntries = zip.entries().asSequence()
            .filter { !it.isDirectory && it.name.endsWith(".dex", ignoreCase = true) }
            .sortedBy { entry ->
                DEX_NUMBER.matchEntire(entry.name.substringAfterLast('/'))
                    ?.groupValues?.get(1)?.toIntOrNull() ?: Int.MAX_VALUE
            }
            .take(MAX_DEX_ENTRIES)
            .toList()
        for (entry in dexEntries) {
            if (entry.size > MAX_DEX_ENTRY_BYTES) {
                Log.w(
                    tag,
                    "Dex entry ${entry.name} in ${apk.name} declares ${entry.size} bytes " +
                        "(cap $MAX_DEX_ENTRY_BYTES); skipped"
                )
                continue
            }
            val dexFile = try {
                val bytes = zip.getInputStream(entry).use { input ->
                    readBytesBounded(input, MAX_DEX_ENTRY_BYTES)
                } ?: continue
                DexBackedDexFile(opcodes, bytes)
            } catch (e: Exception) {
                Log.w(tag, "Could not load dex ${entry.name} in ${apk.name}; skipped", e)
                continue
            }
            val stop = try {
                block(dexFile)
            } catch (e: Exception) {
                Log.w(tag, "Checking dex ${entry.name} in ${apk.name} failed; skipped", e)
                false
            }
            if (stop) return
        }
    }
}

/** Reads up to [maxBytes] proven-declared bytes; null when the stream exceeds it. */
private fun readBytesBounded(input: java.io.InputStream, maxBytes: Long): ByteArray? {
    val out = ByteArrayOutputStream()
    val buffer = ByteArray(128 * 1024)
    var total = 0L
    while (true) {
        val count = input.read(buffer)
        if (count < 0) break
        total += count
        if (total > maxBytes) return null
        out.write(buffer, 0, count)
    }
    return out.toByteArray()
}
