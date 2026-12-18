package com.apkpatcher

import android.app.Application
import androidx.room.Room
import com.apkpatcher.data.local.AnalysisDatabase
import com.apkpatcher.data.local.AnalysisDao
import com.apkpatcher.data.local.ScanHistoryDao
import dagger.hilt.android.HiltAndroidApp
import javax.inject.Singleton
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent

@HiltAndroidApp
class ApkPatcherApp : Application()

@Module
@InstallIn(SingletonComponent::class)
object DatabaseModule {
    @Provides
    @Singleton
    fun provideDatabase(@dagger.hilt.android.qualifiers.ApplicationContext app: android.content.Context): AnalysisDatabase {
        return Room.databaseBuilder(app, AnalysisDatabase::class.java, "analysis.db")
            .fallbackToDestructiveMigration()
            .build()
    }

    @Provides
    @Singleton
    fun provideDao(db: AnalysisDatabase): AnalysisDao = db.analysisDao()

    @Provides
    @Singleton
    fun provideHistoryDao(db: AnalysisDatabase): ScanHistoryDao = db.scanHistoryDao()
}
