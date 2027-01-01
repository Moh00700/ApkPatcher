package com.apkpatcher.util

import java.io.File
import java.util.Locale
import java.util.zip.ZipFile

/**
 * Plans merging a split-APK bundle (.apks/.xapk) into a single standalone
 * APK: the base APK wins every entry conflict, split dexes are renumbered
 * to continue the base dex sequence (`classes.dex`, `classes2.dex`, …),
 * split manifests/`resources.arsc` are skipped (the base manifest and
 * resource table stay authoritative), signature files are dropped (the
 * output is re-signed), and everything else (libs, assets, resources) is
 * copied from splits when the base does not already have it.
 *
 * This is a best-effort merge: classes and native libs from splits become
 * loadable in the single APK, but resources that only exist in a split's
 * own `resources.arsc` cannot be resolved without an aapt2 relink, so
 * split-only UI resources may be missing at runtime.
 *
 * Pure zip-listing logic (no Android dependencies) so the plan is unit
 * testable; the actual byte copying lives in ApkPatcher (aligned writer).
 */
object ApkMerger {

    private val ROOT_DEX = Regex("classes(\\d*)\\.dex")

    data class PlannedEntry(
        /** Entry name in the merged APK. */
        val outputName: String,
        /** Entry name in the source APK it is copied from. */
        val sourceEntry: String,
        /** Index into the source list passed to [plan] (0 = base). */
        val sourceIndex: Int,
        val dexRenumbered: Boolean
    )

    data class Plan(
        val entries: List<PlannedEntry>,
        /** Total dex files in the merged APK (base + renumbered splits). */
        val dexCount: Int,
        /** Dex files contributed by splits (renumbered). */
        val splitDexCount: Int,
        /** Output names dropped because the base (or an earlier split) won. */
        val skippedConflicts: List<String>,
        /** Split manifests/resources.arsc skipped (base stays authoritative). */
        val skippedSplitInternals: Int
    )

    fun isSignatureFile(name: String): Boolean {
        if (!name.startsWith("META-INF/")) return false
        val upper = name.uppercase(Locale.ROOT)
        return upper.endsWith(".SF") || upper.endsWith(".RSA") || upper.endsWith(".DSA") ||
            upper.endsWith(".EC") || upper == "META-INF/MANIFEST.MF"
    }

    fun plan(base: File, splits: List<File>): Plan {
        val sources = listOf(base) + splits
        val entries = ArrayList<PlannedEntry>()
        val seen = HashSet<String>()
        val conflicts = ArrayList<String>()
        var skippedInternals = 0
        var splitDexCount = 0

        // Base dex numbering: classes.dex is #1, classes2.dex is #2, ...
        var nextDexNumber = 1
        val baseDexNumbers = ArrayList<Int>()
        ZipFile(base).use { zip ->
            val names = zip.entries().asSequence().filter { !it.isDirectory }.map { it.name }
            for (name in names) {
                val m = ROOT_DEX.matchEntire(name) ?: continue
                baseDexNumbers.add(m.groupValues[1].toIntOrNull() ?: 1)
            }
        }
        if (baseDexNumbers.isNotEmpty()) {
            nextDexNumber = (baseDexNumbers.maxOrNull() ?: 1) + 1
        }

        sources.forEachIndexed(source@{ sourceIndex, source ->
            val isBase = sourceIndex == 0
            ZipFile(source).use { zip ->
                val names = zip.entries().asSequence()
                    .filter { !it.isDirectory }
                    .map { it.name }
                    .sorted()
                    .toList()
                for (name in names) {
                    if (isSignatureFile(name)) continue
                    if (!isBase && (name == "AndroidManifest.xml" || name == "resources.arsc")) {
                        skippedInternals++
                        continue
                    }
                    val isDex = ROOT_DEX.matchEntire(name) != null
                    var outputName = name
                    var renumbered = false
                    if (isDex && !isBase) {
                        outputName = if (nextDexNumber <= 1) {
                            "classes.dex"
                        } else {
                            "classes$nextDexNumber.dex"
                        }
                        nextDexNumber++
                        renumbered = true
                    }
                    if (!seen.add(outputName)) {
                        conflicts.add(outputName)
                        continue
                    }
                    if (renumbered) splitDexCount++
                    entries.add(
                        PlannedEntry(
                            outputName = outputName,
                            sourceEntry = name,
                            sourceIndex = sourceIndex,
                            dexRenumbered = renumbered
                        )
                    )
                }
            }
        })

        return Plan(
            entries = entries,
            dexCount = entries.count { ROOT_DEX.matchEntire(it.outputName) != null },
            splitDexCount = splitDexCount,
            skippedConflicts = conflicts.distinct(),
            skippedSplitInternals = skippedInternals
        )
    }
}
