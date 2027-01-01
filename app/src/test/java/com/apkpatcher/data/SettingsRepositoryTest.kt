package com.apkpatcher.data

import android.content.Context
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * DataStore snapshot defaults, typed round-trip and legacy
 * SharedPreferences migration. One sequential test method on purpose:
 * the preferences DataStore delegate is a per-file singleton, so
 * splitting state across methods would leak between them.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class SettingsRepositoryTest {

    @Test
    fun defaultsLegacyMigrationAndTypedRoundTrip() = runBlocking {
        val context = RuntimeEnvironment.getApplication()
        val repo = SettingsRepository(context)

        // Defaults before anything is stored/migrated.
        val initial = repo.snapshot()
        assertTrue(initial.autoSelectAll)
        assertFalse(initial.smoothMotion)
        assertFalse(initial.onboardingSeen)
        assertFalse(initial.debuggableBackup)

        // Legacy migration copies typed values by key name.
        val legacy = context.getSharedPreferences("apkpatcher_legacy_test", Context.MODE_PRIVATE)
        legacy.edit()
            .putBoolean("auto_select_all", false)
            .putBoolean("smooth_motion", true)
            .putString("theme_mode", "MIDNIGHT")
            .commit()
        repo.migrateLegacyIfNeeded(legacy)
        val migrated = repo.snapshot()
        assertFalse(migrated.autoSelectAll)
        assertTrue(migrated.smoothMotion)
        assertEquals("MIDNIGHT", migrated.themeMode)

        // Typed round-trip for the newer keys.
        repo.set(SettingsKeys.AMBIENT_TOUCH_MODE, "PUSH")
        repo.set(SettingsKeys.DEBUGGABLE_BACKUP, true)
        repo.set(SettingsKeys.ONBOARDING_SEEN, true)
        val after = repo.snapshot()
        assertEquals("PUSH", after.ambientTouchMode)
        assertTrue(after.debuggableBackup)
        assertTrue(after.onboardingSeen)
    }
}
