package com.apkpatcher.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.TypeConverters
import com.apkpatcher.data.model.AnalysisResult
import kotlinx.coroutines.flow.Flow

@Dao
@TypeConverters(Converters::class)
public interface AnalysisDao {  // <-- ADD public
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(result: AnalysisResult)

    @Query("SELECT * FROM analysis_results ORDER BY analysisTimestamp DESC")
    fun getAll(): Flow<List<AnalysisResult>>

    @Query("SELECT * FROM analysis_results WHERE id = :id")
    suspend fun getById(id: Long): AnalysisResult?

    @Query("DELETE FROM analysis_results")
    suspend fun clearAll()
}
