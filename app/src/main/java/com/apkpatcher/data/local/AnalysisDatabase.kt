package com.apkpatcher.data.local

import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(entities = [ScanRecord::class], version = 5, exportSchema = true)
public abstract class AnalysisDatabase : RoomDatabase() {
    abstract fun scanHistoryDao(): ScanHistoryDao

    companion object {
        /**
         * v1 -> v2: v1 shipped only the (now retired) analysis_results
         * entity; v2 added the scan_history table. Column list matches
         * the v2 entity exactly (later migrations append columns).
         */
        val MIGRATION_1_2: Migration = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `scan_history` (" +
                        "`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, " +
                        "`fileName` TEXT NOT NULL, `appLabel` TEXT, `packageName` TEXT, " +
                        "`versionName` TEXT, `versionCode` INTEGER, " +
                        "`scannedAt` INTEGER NOT NULL, `findingCount` INTEGER NOT NULL, " +
                        "`patchableCount` INTEGER NOT NULL, `rootCount` INTEGER NOT NULL, " +
                        "`appInfoJson` TEXT NOT NULL, `profileJson` TEXT, " +
                        "`findingsJson` TEXT NOT NULL)"
                )
            }
        }

        /** v2 -> v3: adds the tamper-findings JSON column. */
        val MIGRATION_2_3: Migration = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE scan_history ADD COLUMN tamperJson TEXT")
            }
        }

        /** v3 -> v4: adds the persisted source-URI column (history rescan). */
        val MIGRATION_3_4: Migration = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE scan_history ADD COLUMN sourceUri TEXT")
            }
        }

        /**
         * Adds the saved app-icon column (base64 PNG) and removes the retired
         * analysis_results table without dropping existing scan history.
         */
        val MIGRATION_4_5: Migration = object : Migration(4, 5) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE scan_history ADD COLUMN iconPng TEXT")
                db.execSQL("DROP TABLE IF EXISTS analysis_results")
            }
        }
    }
}
