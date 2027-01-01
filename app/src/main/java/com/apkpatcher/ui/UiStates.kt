package com.apkpatcher.ui

import com.apkpatcher.InstalledAppItem
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.AppInfo
import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.analyzer.TamperRisk
import com.apkpatcher.data.local.ScanRecord
import com.apkpatcher.patcher.ApkPatcher
import com.apkpatcher.util.SplitChoice

/**
 * Grouped UI state for [ScannerScreen], replacing its former 140-parameter
 * signature. `ScannerScreen` destructures these into same-named local vals
 * at the top of its body, so the screen logic is untouched; callers
 * (MainActivity) build one of each group from ViewModel state.
 */

/** Scan/import flow state: loaded app, scan session, findings, installed-app/split pickers. */
data class ScanUiState(
    String?,
    Boolean = false,
    Boolean,
    Boolean = false,
    String?,
    List<AnalysisResult>,
    AppProfile? = null,
    Map<String, ApkPatcher.PlannedPatch> = emptyMap(),
    AppInfo? = null,
    List<TamperRisk> = emptyList(),
    Long = 0,
    Long = 0,
    String = "",
    Float = 0f,
    List<InstalledAppItem> = emptyList(),
    Boolean = false,
    List<com.apkpatcher.util.SplitChoice> = emptyList(),
    Boolean = false,
    Boolean = false,
    Boolean = false,
    List<UpdateAlert> = emptyList(),
    AvailableUpdate? = null,
)

/** Patch flow state: rename/package inputs, patch execution, reports, batch queue, presets. */
data class PatchUiState(
    String = "",
    String = "",
    Boolean,
    String?,
    String?,
    ApkPatcher.PatchReport? = null,
    Boolean = false,
    ApkPatcher.DryRunResult? = null,
    String = "com.android.vending",
    Boolean = false,
    Boolean = false,
    Boolean = false,
    String? = null,
    List<BatchItem> = emptyList(),
    Boolean = false,
    List<UserPreset> = emptyList(),
)

/** Settings-tab state: appearance, particles/battery, keystore, update-check and misc toggles. */
data class SettingsUiState(
    Boolean = true,
    Boolean = true,
    Boolean = true,
    Int = 0,
    Boolean = true,
    BackgroundEffect = BackgroundEffect.CONFETTI,
    Float = 1f,
    Float = 1f,
    String = "",
    Boolean = true,
    Boolean = false,
    AmbientTouchMode = AmbientTouchMode.GRAB,
    Int = 100,
    Boolean = false,
    Boolean = false,
    Int = 0,
    Boolean = false,
    Boolean = true,
    ThemeMode = ThemeMode.CLASSIC,
    ThemeStyle = ThemeStyle.DARK,
    Boolean = false,
    Int = 100,
    Long = 0,
    Boolean = false,
    String? = null,
    String? = null,
    Boolean = false,
    String? = null,
)

/** History/diff state: saved records and scan-diff payloads. */
data class HistoryUiState(
    List<ScanRecord> = emptyList(),
    HistoryDiff? = null,
    String? = null,
)

/** Every callback ScannerScreen needs, grouped so the screen signature stays at six parameters. */
data class ScannerActions(
    (Int) -> Unit = {},
    (ThemeMode) -> Unit = {},
    (ThemeStyle) -> Unit = {},
    (Boolean) -> Unit = {},
    () -> Unit,
    () -> Unit = {},
    () -> Unit,
    (String) -> Unit = {},
    (String) -> Unit = {},
    (List<AnalysisResult>, String?, String?, String) -> Unit,
    (List<AnalysisResult>, String?, String?, String) -> Unit = { _, _, _, _ -> },
    () -> Unit = {},
    () -> Unit = {},
    () -> Unit,
    () -> Unit = {},
    () -> Unit = {},
    () -> Unit = {},
    () -> Unit = {},
    () -> Unit = {},
    () -> Unit,
    () -> Unit,
    (ScanRecord) -> Unit = {},
    (ScanRecord) -> Unit = {},
    () -> Unit = {},
    (Long) -> Unit = {},
    () -> Unit = {},
    (Boolean) -> Unit = {},
    (Boolean) -> Unit = {},
    (Boolean) -> Unit = {},
    (Boolean) -> Unit = {},
    () -> Unit = {},
    (String) -> Unit = {},
    (Boolean) -> Unit = {},
    (Boolean) -> Unit = {},
    () -> Unit = {},
    (Boolean) -> Unit = {},
    (Boolean) -> Unit = {},
    (AmbientTouchMode) -> Unit = {},
    (Boolean) -> Unit = {},
    () -> Unit = {},
    (Boolean) -> Unit = {},
    (Boolean) -> Unit = {},
    (String) -> Unit = {},
    (String) -> Unit = {},
    () -> Unit = {},
    (String, Boolean) -> Unit = { _, _ -> },
    (ScanRecord) -> Unit = {},
    () -> Unit = {},
    () -> Unit = {},
    () -> Unit = {},
    () -> Unit = {},
    (String) -> Unit = {},
    () -> Unit = {},
    (Boolean) -> Unit = {},
    () -> Unit = {},
    (String, Set<AnalysisResult.Type>, Boolean) -> Unit = { _, _, _ -> },
    (String) -> Unit = {},
    (Boolean) -> Unit = {},
    (BackgroundEffect) -> Unit = {},
    (Float) -> Unit = {},
    (Float) -> Unit = {},
    (Boolean) -> Unit = {},
    () -> Unit = {},
    () -> Unit = {},
    () -> Unit = {},
    () -> Unit = {},
    (String) -> Unit = {},
    () -> Unit = {},
    (String) -> Unit = {},
    () -> Unit = {},
)
