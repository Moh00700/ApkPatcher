package com.apkpatcher.data.local

import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.room.TypeConverters
import com.apkpatcher.data.model.AnalysisResult

@Database(entities = [AnalysisResult::class, ScanRecord::class], version = 2, exportSchema = false)
@TypeConverters(Converters::class)
public abstract class AnalysisDatabase : RoomDatabase() {
    abstract fun analysisDao(): AnalysisDao
    abstract fun scanHistoryDao(): ScanHistoryDao
}
