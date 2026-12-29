package com.apkpatcher

/**
 * On-disk session snapshot so leaving the app (and Android killing the
 * cached process) does not reset everything to zero. Mirrors the fields
 * a history record carries, plus live-session extras (selections, rename
 * inputs, patched output, interrupted-scan flags).
 */
@kotlinx.serialization.Serializable
internal data class SessionSnapshot(
    val sourcePath: String? = null,
    val sourceUri: String? = null,
    val targetName: String? = null,
    val appInfoJson: String? = null,
    val profileJson: String? = null,
    val findingsJson: String? = null,
    val tamperJson: String? = null,
    val iconPng: String? = null,
    val selectedJson: String? = null,
    val hasScanned: Boolean = false,
    val wasScanning: Boolean = false,
    val wasImporting: Boolean = false,
    val renameLabel: String = "",
    val packageId: String = "",
    val patchedPath: String? = null,
    val pendingInstallPaths: List<String>? = null,
    val reportJson: String? = null,
    /** Last live scan timer reading (ms) so the displayed duration survives process death. */
    val scanElapsedMs: Long = 0,
    val historyView: Boolean = false,
    val currentHistoryUri: String? = null,
    val generation: Int = 0,
    /**
     * Analyzer version that produced [findingsJson]. Restoring findings
     * from an older analyzer silently reuses stale detection results after
     * an update, so snapshots with a different version are discarded on
     * restore and the user rescans fresh.
     */
    val analyzerVersion: Int = 0,
    /** Split APK file names the user excluded in the split picker. */
    val excludedSplitNames: List<String> = emptyList()
)
