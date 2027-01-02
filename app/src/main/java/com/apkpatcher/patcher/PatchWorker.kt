package com.apkpatcher.patcher

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.util.AppJson
import com.apkpatcher.util.FileUtil
import java.io.File
import kotlinx.serialization.Serializable

/** Result payload written by [PatchWorker] for the ViewModel to consume. */
@Serializable
data class WorkerPatchResult(
    val archivePath: String,
    val installPaths: List<String>,
    val report: ApkPatcher.PatchReport
)

/**
 * Process-death-proof patch execution: WorkManager persists the request
 * (inputs are plain paths/flags; findings ride in a JSON file), retries
 * according to its own policy, and the ViewModel only mirrors progress
 * and the final result into UI state. This replaces the hand-rolled
 * foreground-service + session-snapshot resume pattern for patching:
 * if the process dies mid-patch, the work simply continues/restarts and
 * the result file is picked up on relaunch via WorkInfo observation.
 */
class PatchWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        return try {
            val base = File(inputData.getString(KEY_BASE) ?: return Result.failure())
            val findingsFile = File(
                inputData.getString(KEY_FINDINGS_JSON) ?: return Result.failure()
            )
            val findings: List<AnalysisResult> =
                AppJson.decodeOrNull<List<AnalysisResult>>(findingsFile.readText())
                    ?: return Result.failure()
            val splits = inputData.getString(KEY_SPLITS)
                ?.split(File.pathSeparator)
                ?.filter { it.isNotEmpty() }
                ?.map { File(it) }
                ?: emptyList()
            val outDir = File(
                applicationContext.getExternalFilesDir(null) ?: applicationContext.filesDir,
                "patched"
            ).apply { mkdirs() }
            // Progress via a per-work file the UI polls: avoids the
            // ListenableFuture-typed progress APIs entirely (their class
            // is shadowed on this app's classpath by Guava's empty
            // listenablefuture placeholder via apksig).
            val progressFile = File(
                applicationContext.filesDir, "work-progress/$id.txt"
            )
            val progress: (String) -> Unit = { msg ->
                try {
                    progressFile.parentFile?.mkdirs()
                    progressFile.writeText(msg)
                } catch (_: Throwable) {
                }
            }
            val (archivePath, installPaths, report) = if (splits.isNotEmpty()) {
                val bundleReport = ApkPatcher.patchBundle(
                    applicationContext,
                    base,
                    splits,
                    outDir,
                    findings,
                    renameTo = inputData.getString(KEY_RENAME)?.takeIf { it.isNotEmpty() },
                    newPackage = inputData.getString(KEY_PACKAGE)?.takeIf { it.isNotEmpty() },
                    installerTarget = inputData.getString(KEY_INSTALLER) ?: "com.android.vending",
                    spoofSignature = inputData.getBoolean(KEY_SPOOF, false),
                    debuggableBackup = inputData.getBoolean(KEY_DEBUGGABLE, false),
                    securityHardening = inputData.getBoolean(KEY_SECURITY_HARDENING, false),
                    outputStem = inputData.getString(KEY_STEM)?.takeIf { it.isNotEmpty() },
                    onProgress = progress
                )
                Triple(
                    bundleReport.archive.absolutePath,
                    bundleReport.apks.map { it.absolutePath },
                    bundleReport.report
                )
            } else {
                val out = File(
                    outDir,
                    ApkPatcher.patchedOutputName(
                        inputData.getString(KEY_STEM)?.takeIf { it.isNotEmpty() },
                        System.currentTimeMillis(),
                        "apk"
                    )
                )
                val single = ApkPatcher.patch(
                    applicationContext,
                    base,
                    out,
                    findings,
                    renameTo = inputData.getString(KEY_RENAME)?.takeIf { it.isNotEmpty() },
                    newPackage = inputData.getString(KEY_PACKAGE)?.takeIf { it.isNotEmpty() },
                    installerTarget = inputData.getString(KEY_INSTALLER) ?: "com.android.vending",
                    spoofSignature = inputData.getBoolean(KEY_SPOOF, false),
                    debuggableBackup = inputData.getBoolean(KEY_DEBUGGABLE, false),
                    securityHardening = inputData.getBoolean(KEY_SECURITY_HARDENING, false),
                    onProgress = progress
                )
                Triple(out.absolutePath, listOf(out.absolutePath), single)
            }
            FileUtil.pruneOldOutputs(outDir, 3)
            val resultFile = File(
                applicationContext.filesDir, "work-results/$id.json"
            ).apply {
                parentFile?.mkdirs()
                writeText(
                    AppJson.encode(
                        WorkerPatchResult(archivePath, installPaths, report)
                    )
                )
            }
            Result.success(workDataOf(KEY_RESULT_PATH to resultFile.absolutePath))
        } catch (t: Throwable) {
            if (t is kotlinx.coroutines.CancellationException) throw t
            try {
                File(applicationContext.filesDir, "work-results/$id.error").apply {
                    parentFile?.mkdirs()
                    writeText(t.message ?: t.toString())
                }
            } catch (_: Throwable) {
            }
            Result.failure(workDataOf(KEY_ERROR to (t.message ?: t.toString())))
        }
    }

    companion object {
        const val KEY_BASE = "base_path"
        const val KEY_FINDINGS_JSON = "findings_json_path"
        const val KEY_SPLITS = "split_paths"
        const val KEY_RENAME = "rename_to"
        const val KEY_PACKAGE = "new_package"
        const val KEY_INSTALLER = "installer_target"
        const val KEY_SPOOF = "spoof_signature"
        const val KEY_DEBUGGABLE = "debuggable_backup"
        const val KEY_SECURITY_HARDENING = "security_hardening"
        const val KEY_STEM = "output_stem"
        const val KEY_PROGRESS = "progress_msg"
        const val KEY_RESULT_PATH = "result_path"
        const val KEY_ERROR = "error_msg"
    }
}
