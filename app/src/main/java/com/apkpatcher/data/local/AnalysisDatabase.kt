package com.apkpatcher.data.local

import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(entities = [ScanRecord::class], version = 5, exportSchema = false)
public abstract class AnalysisDatabase : RoomDatabase() {
    abstract fun scanHistoryDao(): ScanHistoryDao

    companion object {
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
