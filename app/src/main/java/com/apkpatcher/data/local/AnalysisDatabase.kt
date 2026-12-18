package com.apkpatcher.data.local

import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.room.TypeConverters
import com.apkpatcher.data.model.AnalysisResult

@Database(entities = [AnalysisResult::class], version = 1, exportSchema = false)
@TypeConverters(Converters::class)
public abstract class AnalysisDatabase : RoomDatabase() {  // <-- ADD public
    abstract fun analysisDao(): AnalysisDao
}
