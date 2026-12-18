package com.apkpatcher.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface ScanHistoryDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(record: ScanRecord)

    @Query("SELECT * FROM scan_history ORDER BY scannedAt DESC LIMIT 50")
    fun observeRecent(): Flow<List<ScanRecord>>

    @Query("DELETE FROM scan_history")
    suspend fun clear()

    @Query("DELETE FROM scan_history WHERE id = :id")
    suspend fun deleteById(id: Long)

    @Query(
        "DELETE FROM scan_history WHERE id NOT IN " +
            "(SELECT id FROM scan_history ORDER BY scannedAt DESC LIMIT 50)"
    )
    suspend fun trim()
}
