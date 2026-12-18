package com.apkpatcher.data.model

import androidx.room.Entity
import androidx.room.PrimaryKey
import java.util.Date

@Entity(tableName = "analysis_results")
public data class AnalysisResult(  // <-- ADD public
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val fileName: String,
    val packageName: String?,
    val versionName: String?,
    val versionCode: Long?,
    val minSdk: Int?,
    val targetSdk: Int?,
    val permissions: List<String>,
    val activities: List<String>,
    val services: List<String>,
    val receivers: List<String>,
    val providers: List<String>,
    val libraries: List<String>,
    val interestingStrings: List<String>,
    val dexMethodCount: Int,
    val analysisTimestamp: Date = Date()
)
