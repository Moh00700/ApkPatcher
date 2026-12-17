package com.apkpatcher.data.local

import androidx.room.Database
import androidx.room.RoomDatabase
import com.apkpatcher.data.model.AnalysisResult

@Database(entities = [AnalysisResult::class], version = 1, exportSchema = false)
@TypeConverters(Converters::class)
abstract class AnalysisDatabase : RoomDatabase() {
    abstract fun analysisDao(): AnalysisDao
}
