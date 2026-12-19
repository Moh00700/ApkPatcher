package com.apkpatcher.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

/**
 * One completed scan. App metadata, engine profile and findings are stored as
 * JSON so a past scan can be reopened without keeping the original APK.
 */
@Entity(tableName = "scan_history")
data class ScanRecord(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val fileName: String,
    val appLabel: String? = null,
    val packageName: String? = null,
    val versionName: String? = null,
    val versionCode: Long? = null,
    val scannedAt: Long = System.currentTimeMillis(),
    val findingCount: Int = 0,
    val patchableCount: Int = 0,
    val rootCount: Int = 0,
    val appInfoJson: String,
    val profileJson: String? = null,
    val findingsJson: String,
    val tamperJson: String? = null,
    /** Persisted content:// URI of the picked APK / bundle, used to reload from history. */
    val sourceUri: String? = null,
    /** Base64-encoded PNG of the app icon (small), shown in history and loaded-file cards. */
    val iconPng: String? = null
)
