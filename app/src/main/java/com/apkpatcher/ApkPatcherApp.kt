package com.apkpatcher

import android.app.Application
import androidx.room.Room
import com.apkpatcher.data.local.AnalysisDatabase
import com.apkpatcher.data.local.ScanHistoryDao
import com.apkpatcher.util.FileUtil
import com.apkpatcher.util.AppLog
import java.io.File
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.HiltAndroidApp
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

@HiltAndroidApp
class ApkPatcherApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // Crash safety: persist the in-memory log + stack trace before the
        // process dies, so a crash report can be attached/uploaded later.
        // The previous handler still runs afterwards (platform crash dialog).
        val previousHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, error ->
            try {
                val text = buildString {
                    append("=== crash ${error.javaClass.name}: ${error.message} ===\n")
                    append(error.stackTraceToString())
                    append("\n=== app log ===\n")
                    append(AppLog.exportText(200))
                }
                File(filesDir, "crash-log.txt").writeText(text.takeLast(200_000))
            } catch (_: Throwable) {
                // Never mask the original crash while reporting it.
            }
            previousHandler?.uncaughtException(thread, error)
        }
        // Reap crash-orphaned patcher temp dirs and stale cache picks at
        // process start (previously this only ran on the next import).
        Thread {
            runCatching { FileUtil.cleanStaleCache(cacheDir) }
        }.start()
    }
}

@Module
@InstallIn(SingletonComponent::class)
object DatabaseModule {
    @Provides
    @Singleton
    fun provideDatabase(@dagger.hilt.android.qualifiers.ApplicationContext app: android.content.Context): AnalysisDatabase {
        return Room.databaseBuilder(app, AnalysisDatabase::class.java, "analysis.db")
            .addMigrations(
                AnalysisDatabase.MIGRATION_1_2,
                AnalysisDatabase.MIGRATION_2_3,
                AnalysisDatabase.MIGRATION_3_4,
                AnalysisDatabase.MIGRATION_4_5
            )
            // Upgrade paths must be explicit migrations (see schemas/
            // exported by Room); only downgrades may fall back to a
            // destructive rebuild instead of crashing.
            .fallbackToDestructiveMigrationOnDowngrade(true)
            .build()
    }

    @Provides
    @Singleton
    fun provideHistoryDao(db: AnalysisDatabase): ScanHistoryDao = db.scanHistoryDao()
}
