package com.apkpatcher.ui

import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.data.local.ScanRecord
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BatchLogicTest {

    @Test
    fun versionCompareHandlesPrefixesAndSegments() {
        assertTrue(isNewerVersion("1.10.0", "1.9.9"))
        assertTrue(isNewerVersion("v2.0", "1.9.9"))
        assertFalse(isNewerVersion("1.1", "1.1.0"))
        assertFalse(isNewerVersion("1.0", "2.0"))
        assertFalse(isNewerVersion(null, "1.0"))
        assertTrue(compareVersions("1.2.1", "1.2") > 0)
        assertEquals(0, compareVersions("v1.2", "1.2.0"))
    }

    @Test
    fun parseLatestReleaseOnlyNewer() {
        val newer = parseLatestRelease(
            """{"tag_name":"v1.2.0","html_url":"https://github.com/Moh00700/ApkPatcher/releases/tag/v1.2.0"}""",
            currentVersion = "1.1.0"
        )
        assertEquals("1.2.0", newer?.version)
        assertEquals(
            "https://github.com/Moh00700/ApkPatcher/releases/tag/v1.2.0",
            newer?.url
        )
        assertEquals(
            null,
            parseLatestRelease("""{"tag_name":"v1.0.0"}""", currentVersion = "1.1.0")
        )
        assertEquals(null, parseLatestRelease("not json", currentVersion = "1.0"))
        // Hostile/off-repo release URLs are stripped, never offered.
        val hostile = parseLatestRelease(
            """{"tag_name":"v9.9.9","html_url":"https://example.test/evil.apk"}""",
            currentVersion = "1.0"
        )
        assertEquals("9.9.9", hostile?.version)
        assertEquals(null, hostile?.url)
    }

    @Test
    fun updateWatchFlagsOnlyNewerInstalled() {
        fun record(pkg: String, code: Long, at: Long) = ScanRecord(
            id = at,
            fileName = "$pkg.apk",
            appLabel = pkg,
            packageName = pkg,
            versionName = "v$code",
            versionCode = code,
            scannedAt = at,
            appInfoJson = "{}",
            findingsJson = "[]"
        )
        val records = listOf(
            record("com.example.old", 3, at = 100),
            record("com.example.old", 5, at = 200),
            record("com.example.same", 7, at = 150)
        )
        val installed = mapOf(
            "com.example.old" to (6L to "v6"),
            "com.example.same" to (7L to "v7")
        )
        val alerts = findAvailableUpdates(records, installed)
        assertEquals(1, alerts.size)
        assertEquals("com.example.old", alerts[0].packageName)
        assertEquals(5L, alerts[0].savedVersionCode)
        assertEquals(6L, alerts[0].installedVersionCode)
    }

    @Test
    fun patchDiffMarksAddedRemovedUnchanged() {
        val diff = patchDiffLines(
            "const/4 v0, 0x0\nreturn v0\nnop",
            "const/4 v0, 0x1\nreturn v0\ngoto end"
        )
        val byKind = diff.groupBy({ it.kind }, { it.text })
        assertEquals(listOf("const/4 v0, 0x0", "nop"), byKind[PatchDiffLineKind.REMOVED])
        assertEquals(listOf("const/4 v0, 0x1", "goto end"), byKind[PatchDiffLineKind.ADDED])
        assertEquals(listOf("return v0"), byKind[PatchDiffLineKind.UNCHANGED])
    }

    @Test
    fun patchDiffIdenticalHasNoChanges() {
        val diff = patchDiffLines("a\nb", "a\nb")
        assertTrue(diff.all { it.kind == PatchDiffLineKind.UNCHANGED })
        assertEquals(2, diff.size)
    }

    @Test
    fun userPresetSelectionFiltersTypesAndRecommended() {
        var counter = 0
        fun finding(type: AnalysisResult.Type, recommended: Boolean) = AnalysisResult(
            type = type,
            location = "com.example.X.m${counter}()",
            method = "m",
            confidence = 50,
            description = "d",
            patchHint = "h",
            methodSignature = "L${type.name};->m${counter++}()Z",
            patchable = true,
            autoSelect = recommended
        )
        val findings = listOf(
            finding(AnalysisResult.Type.PREMIUM_CHECK, recommended = true),
            finding(AnalysisResult.Type.PREMIUM_CHECK, recommended = false),
            finding(AnalysisResult.Type.BILLING_GATE, recommended = true),
            finding(AnalysisResult.Type.INSTALL_SOURCE, recommended = true)
        )
        val preset = UserPreset("mine", listOf("PREMIUM_CHECK"), recommendedOnly = true)
        val selected = userPresetSelection(preset, findings, { it.patchable }) { it.autoSelect }
        assertEquals(
            setOf("LPREMIUM_CHECK;->m0()Z"),
            selected
        )
        val all = userPresetSelection(
            preset.copy(recommendedOnly = false), findings, { it.patchable }
        ) { it.autoSelect }
        assertEquals(2, all.size)
    }
}
