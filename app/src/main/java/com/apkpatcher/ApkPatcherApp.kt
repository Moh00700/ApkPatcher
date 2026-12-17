package com.apkpatcher

import android.app.Application
import androidx.room.Room
import com.apkpatcher.data.local.AnalysisDatabase
import com.apkpatcher.data.local.AnalysisDao
import com.apkpatcher.data.parser.ApkParser
import com.apkpatcher.data.repository.AnalysisRepository
import dagger.hilt.android.HiltAndroidApp
import javax.inject.Inject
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
    fun provideDatabase(@dagger.hilt.android.qualifiers.ApplicationContext app: Application): AnalysisDatabase {
        return Room.databaseBuilder(app, AnalysisDatabase::class.java, "analysis.db").build()
    }

    @Provides
    @Singleton
    fun provideDao(db: AnalysisDatabase): AnalysisDao = db.analysisDao()
}

@Module
@InstallIn(SingletonComponent::class)
object RepositoryModule {
    @Provides
    @Singleton
    fun provideRepository(dao: AnalysisDao, parser: ApkParser): AnalysisRepository {
        return AnalysisRepository(dao, parser)
    }
}
