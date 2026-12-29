package com.apkpatcher.ui

/** Lifecycle state of one queued batch item. */
enum class BatchItemStatus { QUEUED, RUNNING, DONE, FAILED, SKIPPED }

/** One file in the batch queue (scan + auto-patch recommended gates). */
data class BatchItem(
    val id: String,
    val fileName: String,
    val status: BatchItemStatus = BatchItemStatus.QUEUED,
    val detail: String? = null,
    val outputPath: String? = null
)
