package com.apkpatcher.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.paging.PagingSource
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

    /** Total saved records (for the history subtitle count). */
    @Query("SELECT COUNT(*) FROM scan_history")
    fun observeCount(): Flow<Int>

    /**
     * Paging source for the history list: server-side search (label /
     * package / file / version, ASCII case-insensitive LIKE) and outcome
     * filtering, newest first. Replaces the old LIMIT-50 + client filter.
     */
    @Query(
        "SELECT * FROM scan_history WHERE " +
            "(:pattern = '' OR appLabel LIKE '%' || :pattern || '%' OR " +
            "packageName LIKE '%' || :pattern || '%' OR " +
            "fileName LIKE '%' || :pattern || '%' OR " +
            "versionName LIKE '%' || :pattern || '%') AND " +
            "(:filterPatchable = 0 OR patchableCount > 0) AND " +
            "(:filterRoot = 0 OR rootCount > 0) " +
            "ORDER BY scannedAt DESC"
    )
    fun pagingSource(
        pattern: String,
        filterPatchable: Boolean,
        filterRoot: Boolean
    ): PagingSource<Int, ScanRecord>
}
