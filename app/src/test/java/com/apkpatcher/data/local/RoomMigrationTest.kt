package com.apkpatcher.data.local

import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * Exercises the hand-written 1->5 migration chain against a real SQLite
 * database (Robolectric shadows): a v1-shaped file (retired
 * analysis_results table only) upgrades through every migration and the
 * scan_history table ends with the full v5 column set, writable.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class RoomMigrationTest {

    private fun helper(
        context: android.content.Context,
        file: File,
        version: Int,
        upgrade: (SupportSQLiteDatabase, Int, Int) -> Unit
    ): SupportSQLiteOpenHelper {
        val callback = object : SupportSQLiteOpenHelper.Callback(version) {
            override fun onConfigure(db: SupportSQLiteDatabase) {}
            override fun onCreate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `analysis_results` " +
                        "(`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL)"
                )
            }
            override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) {
                upgrade(db, oldVersion, newVersion)
            }
            override fun onOpen(db: SupportSQLiteDatabase) {}
        }
        val config = SupportSQLiteOpenHelper.Configuration.builder(context)
            .name(file.absolutePath)
            .callback(callback)
            .build()
        return FrameworkSQLiteOpenHelperFactory().create(config)
    }

    @Test
    fun migrationChain1To5ReachesV5Schema() {
        val context = RuntimeEnvironment.getApplication()
        val file = File(context.cacheDir, "migration-chain-test.db")
        file.delete()

        val v1 = helper(context, file, 1) { _, _, _ -> }
        v1.writableDatabase.close()
        v1.close()

        val v5 = helper(context, file, 5) { db, oldVersion, _ ->
            if (oldVersion < 2) AnalysisDatabase.MIGRATION_1_2.migrate(db)
            if (oldVersion < 3) AnalysisDatabase.MIGRATION_2_3.migrate(db)
            if (oldVersion < 4) AnalysisDatabase.MIGRATION_3_4.migrate(db)
            if (oldVersion < 5) AnalysisDatabase.MIGRATION_4_5.migrate(db)
        }
        val db = v5.writableDatabase
        try {
            val columns = HashSet<String>()
            db.query("PRAGMA table_info(scan_history)").use { cursor ->
                while (cursor.moveToNext()) columns.add(cursor.getString(1))
            }
            assertTrue("iconPng" in columns)
            assertTrue("sourceUri" in columns)
            assertTrue("tamperJson" in columns)
            assertTrue("findingsJson" in columns)

            db.execSQL(
                "INSERT INTO scan_history (fileName, appLabel, packageName, versionName, " +
                    "versionCode, scannedAt, findingCount, patchableCount, rootCount, " +
                    "appInfoJson, profileJson, findingsJson, tamperJson, sourceUri, iconPng) " +
                    "VALUES ('a.apk', 'A', 'com.a', '1', 1, 1, 0, 0, 0, '{}', NULL, '[]', NULL, NULL, NULL)"
            )
            db.query("SELECT COUNT(*) FROM scan_history").use { cursor ->
                assertTrue(cursor.moveToFirst())
                assertEquals(1, cursor.getInt(0))
            }
        } finally {
            db.close()
            v5.close()
        }
    }
}
