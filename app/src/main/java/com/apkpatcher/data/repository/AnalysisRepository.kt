package com.apkpatcher.data.repository

import com.apkpatcher.data.local.AnalysisDao
import com.apkpatcher.data.model.AnalysisResult
import com.apkpatcher.data.parser.ApkParser
import kotlinx.coroutines.flow.Flow
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class AnalysisRepository @Inject constructor(
    private val dao: AnalysisDao,
    private val parser: ApkParser
) {
    val allAnalyses: Flow<List<AnalysisResult>> = dao.getAll()

    suspend fun analyzeAndSave(file: java.io.File): AnalysisResult {
        val result = parser.parseApk(file)
        dao.insert(result)
        return result
    }
}
