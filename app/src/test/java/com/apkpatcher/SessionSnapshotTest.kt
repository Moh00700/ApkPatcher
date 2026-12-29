package com.apkpatcher

import com.apkpatcher.util.AppJson
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The on-disk session snapshot is the only thing standing between a
 * background process kill and a full reset to zero, so its JSON shape
 * must round-trip exactly (findings selections, interrupted flags).
 * (Persist/restore orchestration itself is Android-bound and covered
 * by manual smoke testing per RELEASE_CHECKLIST.md.)
 */
class SessionSnapshotTest {


    @Test
    fun roundTripsAllFields() {
        val snapshot = SessionSnapshot(
            sourcePath = "/data/cache/imported.apks",
            sourceUri = "content://media/external/file/42",
            targetName = "_2c254d19.xapk",
            appInfoJson = """{"label":"Letterboxd","packageName":"com.letterboxd.letterboxd"}""",
            profileJson = """{"dexPatchable":true}""",
            findingsJson = """[{"type":"ROOT_GATE","confidence":99}]""",
            tamperJson = """[]""",
            iconPng = "aWNvbg==",
            selectedJson = """{"a":true,"b":false}""",
            hasScanned = true,
            wasScanning = false,
            wasImporting = false,
            renameLabel = "New Name",
            packageId = "com.example.newid",
            patchedPath = "/data/patched/out.apks",
            pendingInstallPaths = listOf("/data/patched/base.apk"),
            reportJson = """{"applied":[],"skipped":[],"verification":[],"output":"/x.apk"}""",
            historyView = false,
            currentHistoryUri = null
        )
        val restored = AppJson.json.decodeFromString<SessionSnapshot>(AppJson.encode(snapshot))
        assertNotNull(restored)
        assertEquals(snapshot, restored)
    }

    @Test
    fun emptySnapshotRoundTrips() {
        val restored = AppJson.json.decodeFromString<SessionSnapshot>(AppJson.encode(SessionSnapshot()))
        assertNotNull(restored)
        assertEquals(null, restored.sourcePath)
        assertTrue(restored.pendingInstallPaths.isNullOrEmpty())
        assertEquals(false, restored.hasScanned)
    }

    @Test
    fun corruptJsonIsRejectedByCallerCatch() {
        // restoreSession() catches Throwable around fromJson; pin that
        // malformed input actually throws instead of returning partials.
        var threw = false
        try {
            AppJson.json.decodeFromString<SessionSnapshot>("{not json")
        } catch (_: Throwable) {
            threw = true
        }
        assertTrue(threw)
    }
}
