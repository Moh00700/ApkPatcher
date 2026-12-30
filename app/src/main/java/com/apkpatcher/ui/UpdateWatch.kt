package com.apkpatcher.ui

import com.apkpatcher.data.local.ScanRecord

/** One watched package whose installed version is newer than the last scan. */
data class UpdateAlert(
    val packageName: String,
    val label: String?,
    val savedVersionCode: Long?,
    val savedVersionName: String?,
    val installedVersionCode: Long,
    val installedVersionName: String?
)

/**
 * Finds watched packages with a newer installed version than the
 * newest saved scan for the same package. [installed] maps package
 * name to (versionCode, versionName) as reported by PackageManager.
 * Pure logic over the history records; the ViewModel supplies the
 * installed-version map.
 */
fun findAvailableUpdates(
    records: List<ScanRecord>,
    installed: Map<String, Pair<Long, String?>>
): List<UpdateAlert> {
    val latestByPackage = records
        .mapNotNull { record ->
            record.packageName?.takeIf { it.isNotBlank() }?.let { it to record }
        }
        .groupBy({ it.first }, { it.second })
        .mapValues { (_, rs) -> rs.maxByOrNull { it.scannedAt } }
    return latestByPackage.entries.mapNotNull { (pkg, record) ->
        val record = record ?: return@mapNotNull null
        val savedCode = record.versionCode ?: return@mapNotNull null
        val (installedCode, installedName) = installed[pkg] ?: return@mapNotNull null
        if (installedCode > savedCode) {
            UpdateAlert(
                packageName = pkg,
                label = record.appLabel ?: record.fileName,
                savedVersionCode = savedCode,
                savedVersionName = record.versionName,
                installedVersionCode = installedCode,
                installedVersionName = installedName ?: installedCode.toString()
            )
        } else {
            null
        }
    }.sortedBy { it.label?.lowercase() ?: it.packageName }
}
