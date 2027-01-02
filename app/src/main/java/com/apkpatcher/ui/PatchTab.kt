package com.apkpatcher.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.horizontalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.draw.clip
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.res.stringResource
import com.apkpatcher.R
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.AppInfo
import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.patcher.ApkPatcher
import com.apkpatcher.patcher.ManifestRenamer
import com.apkpatcher.ui.PatchGroup

@Composable
private fun presetColor(preset: PatchPreset): Color = when (preset) {
    PatchPreset.UNLOCK_PREMIUM -> purpleColor()
    PatchPreset.REMOVE_ADS -> blueColor()
    PatchPreset.BYPASS_PROTECTIONS -> redColor()
    PatchPreset.EVERYTHING -> accentColor()
}

@Composable
private fun currentPatchGroups(): List<PatchGroup> = listOf(
    PatchGroup(
        "PairIP",
        purpleColor(),
        setOf(AnalysisResult.Type.PAIRIP_GUARD, AnalysisResult.Type.PAIRIP_NATIVE)
    ),
    PatchGroup("License", blueColor(), setOf(AnalysisResult.Type.LICENSE_GATE)),
    PatchGroup("Tamper / signature", redColor(), setOf(AnalysisResult.Type.TAMPER_CHECK)),
    PatchGroup("Install source", tealColor(), setOf(AnalysisResult.Type.INSTALL_SOURCE)),
    PatchGroup(
        "Trackers / ads",
        indigoColor(),
        setOf(AnalysisResult.Type.TRACKER_CALL, AnalysisResult.Type.PROMOTED_CONTENT)
    ),
    PatchGroup(
        "Premium gates",
        goldColor(),
        setOf(
            AnalysisResult.Type.ROOT_GATE,
            AnalysisResult.Type.BILLING_GATE,
            AnalysisResult.Type.PREMIUM_CHECK,
            AnalysisResult.Type.PREF_GATE,
            AnalysisResult.Type.FLAG_TOGGLE,
            AnalysisResult.Type.BRANCH_GATE,
            AnalysisResult.Type.NETWORK_VERIFY,
            AnalysisResult.Type.COROUTINE_GATE,
            AnalysisResult.Type.ENCRYPTED_CONFIG,
            AnalysisResult.Type.OBSCURED_LOGIC,
            AnalysisResult.Type.TLS_PINNING
        )
    )
)

@Composable
private fun SignatureSpoofCard(
    checked: Boolean,
    canEdit: Boolean,
    onChange: (Boolean) -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(
            1.dp,
            if (checked) tealColor().copy(alpha = 0.55f) else scheme.outlineVariant
        ),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Text(
                stringResource(R.string.scan_spoof_signature),
                color = scheme.onSurface,
                fontWeight = FontWeight.Bold,
                fontSize = 15.5.sp
            )
            Spacer(Modifier.height(6.dp))
            Text(
                stringResource(R.string.scan_spoof_signature_sub),
                color = scheme.onSurfaceVariant,
                fontSize = 12.sp,
                lineHeight = 17.sp
            )
            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .clickable(enabled = canEdit) { onChange(!checked) },
                verticalAlignment = Alignment.CenterVertically
            ) {
                Switch(
                    checked = checked,
                    onCheckedChange = null,
                    enabled = canEdit,
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = scheme.onPrimary,
                        checkedTrackColor = scheme.primary,
                        uncheckedThumbColor = scheme.onSurfaceVariant,
                        uncheckedTrackColor = scheme.surfaceVariant
                    )
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    stringResource(R.string.scan_spoof_signature),
                    color = if (checked) tealColor() else scheme.onSurfaceVariant,
                    fontWeight = if (checked) FontWeight.SemiBold else FontWeight.Normal,
                    fontSize = 11.sp,
                    lineHeight = 15.sp
                )
            }
        }
    }
}

@Composable
private fun ManifestFlagsCard(
    checked: Boolean,
    canEdit: Boolean,
    onChange: (Boolean) -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(
            1.dp,
            if (checked) tealColor().copy(alpha = 0.55f) else scheme.outlineVariant
        ),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Text(
                stringResource(R.string.scan_debuggable_backup),
                color = scheme.onSurface,
                fontWeight = FontWeight.Bold,
                fontSize = 15.5.sp
            )
            Spacer(Modifier.height(6.dp))
            Text(
                stringResource(R.string.scan_debuggable_backup_sub),
                color = scheme.onSurfaceVariant,
                fontSize = 12.sp,
                lineHeight = 17.sp
            )
            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .clickable(enabled = canEdit) { onChange(!checked) },
                verticalAlignment = Alignment.CenterVertically
            ) {
                Switch(
                    checked = checked,
                    onCheckedChange = null,
                    enabled = canEdit,
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = scheme.onPrimary,
                        checkedTrackColor = scheme.primary,
                        uncheckedThumbColor = scheme.onSurfaceVariant,
                        uncheckedTrackColor = scheme.surfaceVariant
                    )
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    stringResource(R.string.scan_debuggable_backup),
                    color = if (checked) tealColor() else scheme.onSurfaceVariant,
                    fontWeight = if (checked) FontWeight.SemiBold else FontWeight.Normal,
                    fontSize = 11.sp,
                    lineHeight = 15.sp
                )
            }
        }
    }
}

@Composable
private fun SecurityHardeningCard(
    checked: Boolean,
    canEdit: Boolean,
    onChange: (Boolean) -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, if (checked) tealColor().copy(alpha = 0.55f) else scheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Text("Security hardening", color = scheme.onSurface, fontWeight = FontWeight.Bold, fontSize = 15.5.sp)
            Spacer(Modifier.height(6.dp))
            Text(
                "When selected, the rebuilt APK sets debuggable=false, allowBackup=false, and usesCleartextTraffic=false. This may affect debugging, backup, or apps that require HTTP. Review compatibility before installing.",
                color = scheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 17.sp
            )
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
                    .clickable(enabled = canEdit) { onChange(!checked) },
                verticalAlignment = Alignment.CenterVertically
            ) {
                Switch(checked = checked, onCheckedChange = null, enabled = canEdit)
                Spacer(Modifier.width(8.dp))
                Text("Apply selected manifest hardening", color = if (checked) tealColor() else scheme.onSurfaceVariant,
                    fontWeight = if (checked) FontWeight.SemiBold else FontWeight.Normal, fontSize = 11.sp)
            }
        }
    }
}

@Composable
internal fun DryRunResultCard(
    result: ApkPatcher.DryRunResult?,
    isDryRunning: Boolean
) {
    val scheme = MaterialTheme.colorScheme
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, scheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            if (isDryRunning || result == null) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        strokeWidth = 2.dp,
                        color = scheme.primary
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        "Testing patch (dry run) — compiling + verifying in a temp sandbox…",
                        color = scheme.onSurface,
                        fontWeight = FontWeight.Medium,
                        fontSize = 13.sp
                    )
                }
                return@Column
            }
            Text(
                if (result.success) "Dry run passed" else "Dry run found problems",
                color = if (result.success) greenColor() else redColor(),
                fontWeight = FontWeight.Bold,
                fontSize = 14.sp
            )
            if (result.applied.isNotEmpty()) {
                Spacer(Modifier.height(6.dp))
                Text(
                    "Would apply (${result.applied.size})",
                    color = scheme.onSurfaceVariant,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 11.sp
                )
                result.applied.forEach { line ->
                    Text("• $line", color = scheme.onSurface, fontSize = 11.sp, lineHeight = 15.sp)
                }
            }
            if (result.skipped.isNotEmpty()) {
                Spacer(Modifier.height(6.dp))
                Text(
                    "Skipped (${result.skipped.size})",
                    color = scheme.onSurfaceVariant,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 11.sp
                )
                result.skipped.forEach { line ->
                    Text("• $line", color = scheme.onSurfaceVariant, fontSize = 11.sp, lineHeight = 15.sp)
                }
            }
            if (result.verification.isNotEmpty()) {
                Spacer(Modifier.height(6.dp))
                Text(
                    "Verifier",
                    color = scheme.onSurfaceVariant,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 11.sp
                )
                result.verification.forEach { line ->
                    Text(
                        "• $line",
                        color = if (line.contains("FAILED")) redColor() else scheme.onSurface,
                        fontSize = 11.sp,
                        lineHeight = 15.sp
                    )
                }
            }
        }
    }
}

@Composable
internal fun PatchContent(
    results: List<AnalysisResult>,
    plan: Map<String, ApkPatcher.PlannedPatch>,
    selected: Map<String, Boolean>,
    autoSelectAll: Boolean,
    spoofInstallSource: Boolean,
    spoofSignature: Boolean,
    debuggableBackup: Boolean,
    securityHardening: Boolean,
    profile: AppProfile?,
    appInfo: AppInfo?,
    targetName: String?,
    isImporting: Boolean,
    isScanning: Boolean,
    hasScanned: Boolean,
    renameLabel: String,
    packageId: String,
    isPatching: Boolean,
    patchStatus: String?,
    patchedApkPath: String?,
    patchReport: ApkPatcher.PatchReport?,
    isDryRunning: Boolean = false,
    dryRunResult: ApkPatcher.DryRunResult? = null,
    errorMessage: String?,
    isHistoryView: Boolean,
    onRenameLabelChange: (String) -> Unit,
    onPackageIdChange: (String) -> Unit,
    onSpoofInstallSourceChange: (Boolean) -> Unit,
    onSpoofSignatureChange: (Boolean) -> Unit,
    onDebuggableBackupChange: (Boolean) -> Unit,
    onSecurityHardeningChange: (Boolean) -> Unit,
    installerTarget: String,
    onInstallerTargetChange: (String) -> Unit,
    onToggleSelect: (AnalysisResult) -> Unit,
    onSelectAll: (Boolean) -> Unit,
    onToggleGroup: (List<AnalysisResult>) -> Unit,
    onApplyPreset: (PatchPreset) -> Unit = {},
    userPresets: List<UserPreset> = emptyList(),
    onSaveUserPreset: (String, Set<AnalysisResult.Type>, Boolean) -> Unit = { _, _, _ -> },
    onDeleteUserPreset: (String) -> Unit = {},
    onApplyUserPreset: (UserPreset) -> Unit = {},
    onRequestPatch: (List<AnalysisResult>) -> Unit,
    onRequestDryRun: (List<AnalysisResult>) -> Unit = {},
    onInstall: () -> Unit,
    onShareReport: () -> Unit,
    onRestoreOriginal: () -> Unit = {},
    onExportReport: () -> Unit,
    onExportReportJson: () -> Unit = {},
    onShareApk: () -> Unit,
    onExportApk: () -> Unit,
    onCancelScan: () -> Unit,
    onReset: () -> Unit,
    onDismissError: () -> Unit,
    onOpenScan: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    // Measured sticky-footer height: the list reserves exactly this
    // (replacing the old fixed 144dp guess that could under-reserve).
    var footerHeightDp by remember { mutableIntStateOf(0) }
    val footerDensity = LocalDensity.current
    var patchQuery by rememberSaveable { mutableStateOf("") }
    var showSavePreset by remember { mutableStateOf(false) }
    var presetName by remember { mutableStateOf("") }
    var presetRecommendedOnly by remember { mutableStateOf(true) }
    var expandedDiffSig by rememberSaveable { mutableStateOf<String?>(null) }
    // Memoized on their real inputs (see ScanTab): filtering/grouping ran
    // on every recomposition, including scan-timer ticks. `selected` is a
    // SnapshotStateMap, so keying on it re-runs when its contents change.
    fun isSelected(r: AnalysisResult): Boolean =
        isFindingSelected(r, profile, selected, autoSelectAll, spoofInstallSource)
    val patchableAll = remember(results, profile) {
        results.filter { isAutoPatchable(it, profile) }
    }
    val patchable = remember(patchableAll, patchQuery) {
        if (patchQuery.isBlank()) {
            patchableAll
        } else {
            val q = patchQuery.trim()
            patchableAll.filter { r ->
                r.location.contains(q, ignoreCase = true) ||
                    r.method.contains(q, ignoreCase = true) ||
                    typeLabel(r.type).contains(q, ignoreCase = true) ||
                    r.description.contains(q, ignoreCase = true) ||
                    r.evidence.any { it.contains(q, ignoreCase = true) }
            }
        }
    }
    val installerFindings = remember(patchableAll) {
        patchableAll.filter { it.type == AnalysisResult.Type.INSTALL_SOURCE }
    }
    val manual = results.size - patchableAll.size
    val chosen = remember(patchableAll, profile, selected, autoSelectAll, spoofInstallSource) {
        patchableAll.filter { isSelected(it) }
    }
    // Group the patchable findings by category so the user can select a whole
    // defense layer (PairIP, license, tamper checks, …) with one tap instead of
    // ticking every individual card.
    // currentPatchGroups() is @Composable (its colour helpers read theme
    // state), so it must run in the composable context — evaluate it up
    // front and let the remember lambda do plain data work only.
    val currentGroups = currentPatchGroups()
    val patchGroups = remember(patchable) {
        currentGroups
            .map { group -> group to patchable.filter { it.type in group.types } }
            .filter { it.second.isNotEmpty() }
    }
    val chosenRunnable = chosen.isNotEmpty() && chosen.all { isAutoPatchable(it, profile) }
    val currentLabel = appInfo?.label?.takeIf { it.isNotBlank() } ?: targetName
    val trimmedRename = renameLabel.trim()
    val renameActive = trimmedRename.isNotEmpty() && trimmedRename != currentLabel
    val currentPackage = appInfo?.packageName
    val trimmedPackage = packageId.trim()
    val packageActive = trimmedPackage.isNotEmpty() && trimmedPackage != currentPackage
    val packageError = if (trimmedPackage.isEmpty()) null else ManifestRenamer.packageNameError(trimmedPackage)
    val canEdit = !isHistoryView && appInfo != null && !isImporting && !isScanning && !isPatching
    var renameExpanded by remember { mutableStateOf(true) }
    var packageExpanded by remember { mutableStateOf(true) }
    val canPatchNow = canEdit && packageError == null && (
        chosenRunnable ||
            (chosen.isEmpty() && (renameActive || packageActive))
        )

    Box(Modifier.fillMaxSize()) {
    LazyColumn(
        state = rememberLazyListState(),
        modifier = Modifier
            .fillMaxSize()
            .imePadding()
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
        Spacer(Modifier.height(8.dp))
        SectionLabel(stringResource(R.string.section_patch))
        Spacer(Modifier.height(8.dp))

        PatchWorkflowCard(
            appLoaded = appInfo != null && !isHistoryView,
            historyView = isHistoryView,
            selectedCount = chosen.size,
            hasChanges = chosen.isNotEmpty() ||
                renameActive ||
                packageActive ||
                spoofInstallSource ||
                spoofSignature ||
                debuggableBackup ||
                securityHardening,
            dryRunCompleted = dryRunResult != null,
            isPatching = isPatching,
            isComplete = patchedApkPath != null && !isPatching
        )

        Spacer(Modifier.height(8.dp))

        if (patchedApkPath != null) {
            PatchedCard(patchedApkPath, onInstall, onShareApk, onExportApk)
            Spacer(Modifier.height(10.dp))
        }
        if (isPatching) {
            PatchProgress(patchStatus ?: stringResource(R.string.patch_progress_patching))
            if (patchReport != null) {
                Spacer(Modifier.height(8.dp))
                PatchReportCard(
                    report = patchReport,
                    onShare = onShareReport,
                    onExport = onExportReport,
                    onExportJson = onExportReportJson,
                    onRestore = onRestoreOriginal
                )
            }
        } else if (patchReport != null) {
            PatchReportCard(
                report = patchReport,
                onShare = onShareReport,
                onExport = onExportReport,
                onExportJson = onExportReportJson,
                onRestore = onRestoreOriginal
            )
        } else {
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                border = BorderStroke(1.dp, scheme.outlineVariant),
                colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
            ) {
                Column(Modifier.fillMaxWidth().padding(14.dp)) {
                    Text(
                        stringResource(R.string.patch_none_applied),
                        color = scheme.onSurface,
                        fontWeight = FontWeight.Medium,
                        fontSize = 14.sp
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        if (isHistoryView) {
                            stringResource(R.string.patch_history_only)
                        } else {
                            stringResource(R.string.patch_tick_hint)
                        },
                        color = scheme.onSurfaceVariant,
                        fontSize = 12.sp,
                        lineHeight = 17.sp
                    )
                }
            }
        }
        }
        val serverCount = results.count { it.serverEnforced }
        if (serverCount > 0) {
            item { ServerGateCard(serverCount) }
        }
        if (isDryRunning || dryRunResult != null) {
            item { DryRunResultCard(dryRunResult, isDryRunning) }
        }
        item {
        Spacer(Modifier.height(18.dp))
        SectionLabel(stringResource(R.string.section_rename))
        Spacer(Modifier.height(6.dp))
        Text(
            stringResource(R.string.patch_rename_sub),
            color = scheme.onSurfaceVariant,
            fontSize = 12.sp,
            lineHeight = 17.sp
        )
        Spacer(Modifier.height(8.dp))
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(14.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            stringResource(R.string.patch_new_app_name),
                            color = scheme.onSurface,
                            fontWeight = FontWeight.Medium,
                            fontSize = 13.5.sp
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            stringResource(R.string.patch_current_name, currentLabel ?: stringResource(R.string.patch_unknown)),
                            color = scheme.onSurfaceVariant,
                            fontSize = 11.5.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    TextButton(onClick = { renameExpanded = !renameExpanded }) {
                        Text(
                            if (renameExpanded) "Collapse" else "Expand",
                            color = scheme.onSurfaceVariant,
                            fontWeight = FontWeight.Normal,
                            fontSize = 11.sp
                        )
                    }
                }
                if (renameExpanded) {
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = renameLabel,
                    onValueChange = onRenameLabelChange,
                    enabled = canEdit,
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = {
                        Text(
                            currentLabel ?: "New app name",
                            color = scheme.onSurfaceVariant,
                            fontSize = 12.5.sp
                        )
                    },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    textStyle = MaterialTheme.typography.bodyMedium.copy(color = scheme.onSurface, fontSize = 13.sp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = scheme.primary,
                        unfocusedBorderColor = scheme.outline.copy(alpha = 0.65f),
                        disabledBorderColor = scheme.outline.copy(alpha = 0.35f),
                        cursorColor = scheme.primary,
                        focusedContainerColor = scheme.surface,
                        unfocusedContainerColor = scheme.surface,
                        disabledContainerColor = scheme.surface
                    )
                )
                if (isHistoryView) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        stringResource(R.string.patch_history_view_rename),
                        color = orangeColor(),
                        fontSize = 11.sp
                    )
                } else if (appInfo == null && !isImporting) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        stringResource(R.string.patch_import_first_rename),
                        color = scheme.onSurfaceVariant,
                        fontSize = 11.sp
                    )
                }
                if (trimmedRename.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        if (renameActive) {
                            "Will rename to \"$trimmedRename\"."
                        } else {
                            "Same as the current name."
                        },
                        color = if (renameActive) tealColor() else scheme.onSurfaceVariant,
                        fontWeight = if (renameActive) FontWeight.SemiBold else FontWeight.Normal,
                        fontSize = 11.sp
                    )
                }
                } // if (renameExpanded)
            }
        }

        }
        item {
        Spacer(Modifier.height(18.dp))
        SectionLabel(stringResource(R.string.section_change_package))
        Spacer(Modifier.height(6.dp))
        Text(
            stringResource(R.string.patch_package_sub),
            color = scheme.onSurfaceVariant,
            fontSize = 11.5.sp,
            lineHeight = 16.sp
        )
        Spacer(Modifier.height(8.dp))
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(14.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            stringResource(R.string.patch_new_package_id),
                            color = scheme.onSurface,
                            fontWeight = FontWeight.Medium,
                            fontSize = 13.5.sp
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            stringResource(R.string.patch_current_package, currentPackage ?: stringResource(R.string.patch_unknown)),
                            color = scheme.onSurfaceVariant,
                            fontSize = 11.5.sp,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    TextButton(onClick = { packageExpanded = !packageExpanded }) {
                        Text(
                            if (packageExpanded) "Collapse" else "Expand",
                            color = scheme.onSurfaceVariant,
                            fontWeight = FontWeight.Normal,
                            fontSize = 11.sp
                        )
                    }
                }
                if (packageExpanded) {
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = packageId,
                    onValueChange = onPackageIdChange,
                    enabled = canEdit,
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = {
                        Text(
                            stringResource(R.string.patch_package_example),
                            color = scheme.onSurfaceVariant,
                            fontSize = 12.5.sp
                        )
                    },
                    singleLine = true,
                    isError = packageError != null,
                    shape = RoundedCornerShape(14.dp),
                    textStyle = MaterialTheme.typography.bodyMedium.copy(color = scheme.onSurface, fontSize = 13.sp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = scheme.primary,
                        unfocusedBorderColor = scheme.outline.copy(alpha = 0.65f),
                        disabledBorderColor = scheme.outline.copy(alpha = 0.35f),
                        errorBorderColor = redColor(),
                        cursorColor = scheme.primary,
                        focusedContainerColor = scheme.surface,
                        unfocusedContainerColor = scheme.surface,
                        disabledContainerColor = scheme.surface
                    )
                )
                if (isHistoryView) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        stringResource(R.string.patch_history_view_package),
                        color = orangeColor(),
                        fontSize = 11.sp
                    )
                } else if (appInfo == null && !isImporting) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        stringResource(R.string.patch_import_first_package),
                        color = scheme.onSurfaceVariant,
                        fontSize = 11.sp
                    )
                }
                if (packageError != null) {
                    Spacer(Modifier.height(6.dp))
                    Text(packageError, color = redColor(), fontSize = 11.sp)
                } else if (trimmedPackage.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        if (packageActive) {
                            "Will change the package to $trimmedPackage. Install may fail if splits depend on the old ID."
                        } else {
                            "Same as the current package ID."
                        },
                        color = if (packageActive) orangeColor() else scheme.onSurfaceVariant,
                        fontWeight = if (packageActive) FontWeight.SemiBold else FontWeight.Normal,
                        fontSize = 11.sp,
                        lineHeight = 15.sp
                    )
                }
                } // if (packageExpanded)
            }
        }

        }
        item {
        Spacer(Modifier.height(18.dp))
        InstallSourceCard(
            checked = spoofInstallSource,
            detected = installerFindings.size,
            canEdit = canEdit,
            targetPackage = installerTarget,
            onTargetChange = onInstallerTargetChange,
            onChange = onSpoofInstallSourceChange
        )

        }
        item {
        Spacer(Modifier.height(18.dp))
        SignatureSpoofCard(
            checked = spoofSignature,
            canEdit = canEdit,
            onChange = onSpoofSignatureChange
        )
        }
        item {
        Spacer(Modifier.height(18.dp))
        ManifestFlagsCard(
            checked = debuggableBackup,
            canEdit = canEdit,
            onChange = onDebuggableBackupChange
        )
        }
        item {
        Spacer(Modifier.height(18.dp))
        SecurityHardeningCard(
            checked = securityHardening,
            canEdit = canEdit,
            onChange = onSecurityHardeningChange
        )
        }
        item {
        Spacer(Modifier.height(18.dp))
        SectionLabel(stringResource(R.string.section_patch_app))
        Spacer(Modifier.height(6.dp))
        Text(
            stringResource(R.string.patch_uninstall_notice),
            color = scheme.onSurfaceVariant,
            fontSize = 12.5.sp,
            lineHeight = 18.sp
        )
        }
        if (isImporting) {
            item { PatchProgress(stringResource(R.string.patch_progress_loading)) }
        } else if (isScanning) {
            item { PatchProgress(patchStatus ?: stringResource(R.string.patch_progress_scanning)) }
        } else if (!hasScanned && !isHistoryView) {
            item {
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                border = BorderStroke(1.dp, scheme.outlineVariant),
                colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
            ) {
                Column(Modifier.fillMaxWidth().padding(14.dp)) {
                    Text(
                        stringResource(R.string.patch_not_scanned_title),
                        color = scheme.onSurface,
                        fontWeight = FontWeight.Medium,
                        fontSize = 14.sp
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        stringResource(R.string.patch_not_scanned_body),
                        color = scheme.onSurfaceVariant,
                        fontSize = 12.sp,
                        lineHeight = 17.sp
                    )
                    Spacer(Modifier.height(10.dp))
                    Button(
                        onClick = onOpenScan,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                        shape = RoundedCornerShape(28.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = scheme.primary,
                            contentColor = scheme.onPrimary
                        )
                    ) {
                        Text(stringResource(R.string.patch_go_to_scan), fontWeight = FontWeight.Medium, fontSize = 13.sp)
                    }
                }
            }
            }
        } else if (patchable.isEmpty()) {
            item {
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                border = BorderStroke(1.dp, scheme.outlineVariant),
                colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
            ) {
                Column(Modifier.fillMaxWidth().padding(14.dp)) {
                    Text(
                        stringResource(R.string.patch_nothing_autopatch),
                        color = scheme.onSurface,
                        fontWeight = FontWeight.Medium,
                        fontSize = 14.sp
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        when {
                            isHistoryView -> "History view is read-only. Reload the APK from Scan to patch or rename it."
                            results.isEmpty() -> "No premium gate findings were detected in this scan. You can still rename the app above and tap the button below."
                            else -> "This scan has $manual finding(s), but none can be rewritten automatically. Follow the manual steps in the Scan tab."
                        },
                        color = scheme.onSurfaceVariant,
                        fontSize = 12.sp,
                        lineHeight = 17.sp
                    )
                }
            }
            }
        } else {
            item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    if (patchQuery.isBlank()) "${patchableAll.size} patchable finding(s)" else "${patchable.size} of ${patchableAll.size} patchable finding(s)",
                    color = scheme.onSurface,
                    fontWeight = FontWeight.Medium,
                    fontSize = 13.sp,
                    modifier = Modifier.weight(1f)
                )
                TextButton(onClick = { onSelectAll(true) }, enabled = canEdit) {
                    Text(stringResource(R.string.action_select_all), color = scheme.primary, fontWeight = FontWeight.Medium, fontSize = 11.5.sp)
                }
                TextButton(onClick = { onSelectAll(false) }, enabled = canEdit) {
                    Text(stringResource(R.string.action_clear_short), color = scheme.onSurfaceVariant, fontWeight = FontWeight.Medium, fontSize = 11.5.sp)
                }
            }
            Spacer(Modifier.height(10.dp))
            Text(
                stringResource(R.string.patch_presets_hint),
                color = scheme.onSurfaceVariant,
                fontSize = 11.5.sp
            )
            Spacer(Modifier.height(6.dp))
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                verticalAlignment = Alignment.CenterVertically
            ) {
                PatchPreset.entries.forEachIndexed { index, preset ->
                    if (index > 0) Spacer(Modifier.width(6.dp))
                    val presetActive = presetSelection(preset, patchableAll) { true }.let { sigs ->
                        sigs.isNotEmpty() &&
                            patchableAll
                                .filter { it.type != AnalysisResult.Type.INSTALL_SOURCE }
                                .all { isSelected(it) == (it.methodSignature in sigs) }
                    }
                    FilterChipBox(
                        label = preset.label,
                        color = presetColor(preset),
                        active = presetActive
                    ) { if (canEdit) onApplyPreset(preset) }
                }
            }
            if (userPresets.isNotEmpty() || chosen.isNotEmpty()) {
                Spacer(Modifier.height(10.dp))
                Text(
                    stringResource(R.string.patch_your_presets),
                    color = scheme.onSurfaceVariant,
                    fontSize = 11.5.sp
                )
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    userPresets.forEachIndexed { index, preset ->
                        if (index > 0) Spacer(Modifier.width(6.dp))
                        FilterChipBox(
                            label = preset.name,
                            color = accentColor(),
                            active = false
                        ) { if (canEdit) onApplyUserPreset(preset) }
                    }
                    if (userPresets.isNotEmpty()) Spacer(Modifier.width(6.dp))
                    FilterChipBox(
                        label = stringResource(R.string.patch_save_current),
                        color = scheme.primary,
                        active = false
                    ) { if (canEdit) { presetName = ""; showSavePreset = true } }
                }
                if (showSavePreset) {
                    AlertDialog(
                        onDismissRequest = { showSavePreset = false },
                        containerColor = scheme.surfaceContainerHigh,
                        title = {
                            Text(stringResource(R.string.patch_save_preset_title), color = scheme.onSurface, fontWeight = FontWeight.Normal)
                        },
                        text = {
                            Column {
                                Text(
                                    stringResource(R.string.patch_save_preset_body),
                                    color = scheme.onSurfaceVariant,
                                    fontSize = 12.sp
                                )
                                Spacer(Modifier.height(10.dp))
                                OutlinedTextField(
                                    value = presetName,
                                    onValueChange = { presetName = it },
                                    modifier = Modifier.fillMaxWidth(),
                                    placeholder = { Text(stringResource(R.string.patch_preset_name), fontSize = 12.sp) },
                                    singleLine = true,
                                    shape = RoundedCornerShape(14.dp)
                                )
                                Spacer(Modifier.height(8.dp))
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text(
                                        stringResource(R.string.patch_recommended_only),
                                        color = scheme.onSurface,
                                        fontSize = 12.5.sp,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Switch(
                                        checked = presetRecommendedOnly,
                                        onCheckedChange = { presetRecommendedOnly = it }
                                    )
                                }
                                if (userPresets.isNotEmpty()) {
                                    Spacer(Modifier.height(10.dp))
                                    Text(
                                        stringResource(R.string.patch_existing_presets),
                                        color = scheme.onSurfaceVariant,
                                        fontWeight = FontWeight.Normal,
                                        fontSize = 11.sp
                                    )
                                    userPresets.forEach { existing ->
                                        Row(
                                            modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Text(
                                                existing.name,
                                                color = scheme.onSurface,
                                                fontSize = 12.5.sp,
                                                modifier = Modifier.weight(1f)
                                            )
                                            TextButton(onClick = { onDeleteUserPreset(existing.name) }) {
                                                Text(stringResource(R.string.action_delete), color = redColor(), fontSize = 11.5.sp)
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        confirmButton = {
                            TextButton(
                                onClick = {
                                    val types = chosen.map { it.type }.toSet()
                                    if (presetName.isNotBlank() && types.isNotEmpty()) {
                                        onSaveUserPreset(
                                            presetName.trim(), types, presetRecommendedOnly
                                        )
                                    }
                                    showSavePreset = false
                                }
                            ) {
                                Text(stringResource(R.string.action_save), color = scheme.primary, fontWeight = FontWeight.Normal)
                            }
                        },
                        dismissButton = {
                            TextButton(onClick = { showSavePreset = false }) {
                                Text(stringResource(R.string.action_cancel), color = scheme.onSurfaceVariant)
                            }
                        }
                    )
                }
            }
            Spacer(Modifier.height(10.dp))
            OutlinedTextField(
                value = patchQuery,
                onValueChange = { patchQuery = it },
                modifier = Modifier.fillMaxWidth(),
                placeholder = {
                    Text(stringResource(R.string.patch_filter_hint), color = scheme.onSurfaceVariant, fontSize = 12.sp)
                },
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
                textStyle = MaterialTheme.typography.bodyMedium.copy(color = scheme.onSurface, fontSize = 12.5.sp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = scheme.primary,
                    unfocusedBorderColor = scheme.outline.copy(alpha = 0.65f),
                    cursorColor = scheme.primary,
                    focusedContainerColor = scheme.surface,
                    unfocusedContainerColor = scheme.surface
                )
            )
            if (patchGroups.isNotEmpty()) {
                Spacer(Modifier.height(10.dp))
                Text(
                    stringResource(R.string.patch_quick_groups_hint),
                    color = scheme.onSurfaceVariant,
                    fontSize = 11.5.sp
                )
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    patchGroups.forEach { (group, findings) ->
                        PatchGroupChip(
                            label = group.label,
                            color = group.color,
                            total = findings.size,
                            selectedCount = findings.count { isSelected(it) },
                            enabled = canEdit,
                            onClick = { onToggleGroup(findings) }
                        )
                        Spacer(Modifier.width(8.dp))
                    }
                }
            }
            } // patch-controls item
            items(patchable, key = { "${it.type.name}:${it.methodSignature.ifBlank { it.location }}:${it.assetPath.orEmpty()}" }) { r ->
                    val planned = plan[r.methodSignature]
                    val checked = isSelected(r)
                    val color = typeColor(r.type)
                    val pressSource = remember { MutableInteractionSource() }
                    OutlinedCard(
                        modifier = Modifier
                            .animateItem()
                            .fillMaxWidth()
                            .expressivePress(pressSource)
                            .clickable(
                                enabled = canEdit,
                                interactionSource = pressSource,
                                indication = null
                            ) { onToggleSelect(r) },
                        shape = RoundedCornerShape(24.dp),
                        border = BorderStroke(
                            1.dp,
                            if (checked) color.copy(alpha = 0.55f) else scheme.outline.copy(alpha = 0.40f)
                        ),
                        colors = CardDefaults.outlinedCardColors(
                            containerColor = scheme.surface
                        )
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = null,
                                enabled = canEdit,
                                colors = CheckboxDefaults.colors(
                                    checkedColor = color,
                                    checkmarkColor = contrastingContentColor(color),
                                    uncheckedColor = scheme.onSurfaceVariant
                                )
                            )
                            Spacer(Modifier.width(4.dp))
                            Column(Modifier.weight(1f)) {
                                Text(
                                    r.description,
                                    color = scheme.onSurface,
                                    fontWeight = FontWeight.Medium,
                                    fontSize = 12.5.sp,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Spacer(Modifier.height(2.dp))
                                val planLine = when {
                                    planned == null -> r.location
                                    planned.applicable -> "Will rewrite: ${planned.detail}"
                                    else -> "Needs manual edit: ${planned.detail}"
                                }
                                Text(
                                    planLine,
                                    color = if (planned != null && !planned.applicable) orangeColor() else scheme.onSurfaceVariant,
                                    fontSize = 10.5.sp,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                                if (planned != null && planned.applicable &&
                                    planned.before.isNotBlank() && planned.after.isNotBlank()
                                ) {
                                    TextButton(
                                        onClick = {
                                            expandedDiffSig =
                                                if (expandedDiffSig == r.methodSignature) {
                                                    null
                                                } else {
                                                    r.methodSignature
                                                }
                                        }
                                    ) {
                                        Text(
                                            if (expandedDiffSig == r.methodSignature) {
                                                "Hide diff"
                                            } else {
                                                "Before/after diff"
                                            },
                                            color = scheme.primary,
                                            fontWeight = FontWeight.Normal,
                                            fontSize = 11.sp
                                        )
                                    }
                                    if (expandedDiffSig == r.methodSignature) {
                                        BeforeAfterDiff(
                                            before = planned.before,
                                            after = planned.after,
                                            language = diffLanguageForClassName(planned.className)
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            if (manual > 0) {
                item {
                Text(
                    stringResource(R.string.patch_manual_count, manual),
                    color = scheme.onSurfaceVariant,
                    fontSize = 11.5.sp
                )
                }
            }
        }

        if (isHistoryView) {
            item {
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                border = BorderStroke(1.dp, scheme.outlineVariant),
                colors = CardDefaults.outlinedCardColors(containerColor = orangeColor().copy(alpha = 0.10f))
            ) {
                Text(
                    stringResource(R.string.patch_history_banner),
                    color = orangeColor(),
                    fontSize = 11.5.sp,
                    modifier = Modifier.fillMaxWidth().padding(12.dp)
                )
            }
            }
        }
        if (profile != null && !profile.dexPatchable && !chosenRunnable) {
            item {
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                border = BorderStroke(1.dp, scheme.outlineVariant),
                colors = CardDefaults.outlinedCardColors(containerColor = orangeColor().copy(alpha = 0.08f))
            ) {
                Text(
                    stringResource(R.string.patch_engine_note, profile.label),
                    color = orangeColor(),
                    fontSize = 11.5.sp,
                    modifier = Modifier.fillMaxWidth().padding(12.dp)
                )
            }
            }
        }

        if (errorMessage != null) {
            item { ErrorCard(errorMessage, onDismissError) }
        }
        // Reserve room for the sticky footer below (button + links row),
        // measured from the footer itself via onGloballyPositioned.
        item { Spacer(Modifier.height(footerHeightDp.dp)) }
    }
    Box(
        modifier = Modifier
            .align(Alignment.BottomCenter)
            .fillMaxWidth()
            .onGloballyPositioned { coords ->
                footerHeightDp = with(footerDensity) { coords.size.height.toDp().value.toInt() } + 8
            }
            .background(scheme.background)
            .imePadding()
            .padding(horizontal = 16.dp, vertical = 10.dp)
    ) {
        Column(Modifier.fillMaxWidth()) {
        Button(
            onClick = { onRequestPatch(chosen) },
            enabled = canPatchNow,
            modifier = Modifier.fillMaxWidth().height(52.dp),
            shape = RoundedCornerShape(28.dp),
            colors = ButtonDefaults.buttonColors(containerColor = scheme.primary, contentColor = scheme.onPrimary)
        ) {
            Text(
                when {
                    isPatching -> stringResource(R.string.patch_progress_patching)
                    isHistoryView -> "History view"
                    chosen.isNotEmpty() && renameActive && packageActive -> "Patch app (${chosen.size}) + rename + new ID"
                    chosen.isNotEmpty() && renameActive -> "Patch app (${chosen.size}) + rename"
                    chosen.isNotEmpty() && packageActive -> "Patch app (${chosen.size}) + new ID"
                    chosen.isNotEmpty() -> "Patch app (${chosen.size})"
                    renameActive && packageActive -> "Rename + change package ID"
                    renameActive -> "Rename app"
                    packageActive -> "Change package ID"
                    else -> "Patch app"
                },
                fontWeight = FontWeight.Medium,
                fontSize = 13.5.sp
            )
        }
        Spacer(Modifier.height(8.dp))
        OutlinedButton(
            onClick = { onRequestDryRun(chosen) },
            enabled = canPatchNow,
            modifier = Modifier.fillMaxWidth().height(44.dp),
            shape = RoundedCornerShape(22.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
            colors = ButtonDefaults.outlinedButtonColors(contentColor = scheme.primary)
        ) {
            Text(
                if (isDryRunning) {
                    "Testing patch…"
                } else {
                    "Test Patch (Dry Run)"
                },
                color = if (isDryRunning) scheme.onSurfaceVariant else scheme.primary,
                fontWeight = FontWeight.Medium,
                fontSize = 13.sp
            )
        }
        Spacer(Modifier.height(4.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            TextButton(onClick = onOpenScan) {
                Text(stringResource(R.string.patch_back_to_scan), color = scheme.onSurfaceVariant, fontWeight = FontWeight.Normal, fontSize = 12.sp)
            }
            TextButton(
                onClick = if (isScanning) onCancelScan else onReset,
                enabled = !isPatching
            ) {
                Text(
                    stringResource(if (isScanning) R.string.stop_scan else R.string.new_scan),
                    color = scheme.primary,
                    fontWeight = FontWeight.Normal,
                    fontSize = 12.sp
                )
            }
        }
        }
    }
    } // outer Box
}


@Composable
private fun PatchWorkflowCard(
    appLoaded: Boolean,
    historyView: Boolean,
    selectedCount: Int,
    hasChanges: Boolean,
    dryRunCompleted: Boolean,
    isPatching: Boolean,
    isComplete: Boolean
) {
    val scheme = MaterialTheme.colorScheme

    val steps = listOf(
        "Load APK",
        "Configure",
        "Review",
        "Patch"
    )

    val completed = listOf(
        appLoaded,
        hasChanges,
        dryRunCompleted || isComplete,
        isComplete
    )

    val activeStep = when {
        isPatching -> 3
        isComplete -> 4
        dryRunCompleted -> 3
        hasChanges -> 2
        appLoaded -> 1
        else -> 0
    }

    val status = when {
        historyView ->
            "History records are view-only. Reload the APK to make changes."

        isPatching ->
            "Applying your selected changes. Keep the app open until the operation finishes."

        isComplete ->
            "Your patched APK is ready. Use the result controls to install, share or export it."

        !appLoaded ->
            "Start by importing an APK or selecting an installed application."

        dryRunCompleted ->
            "The dry run has finished. Review its results before applying the patch."

        hasChanges && selectedCount > 0 ->
            "$selectedCount finding(s) selected. You can run an optional dry run before patching."

        hasChanges ->
            "Your configuration is ready. Review the changes before patching."

        else ->
            "Choose the findings or configuration changes you want to apply."
    }

    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        border = BorderStroke(1.dp, scheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(
            containerColor = scheme.surface
        )
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp)
        ) {
            Text(
                "PATCH WORKFLOW",
                color = scheme.primary,
                fontWeight = FontWeight.Bold,
                fontSize = 10.sp,
                letterSpacing = 1.2.sp
            )

            Spacer(Modifier.height(12.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                steps.forEachIndexed { index, label ->
                    val isDone = completed[index]
                    val isActive = index == activeStep && !isDone

                    val circleColor = when {
                        isDone -> tealColor()
                        isActive -> scheme.primary
                        else -> scheme.surfaceVariant
                    }

                    val textColor = when {
                        isDone || isActive -> Color.White
                        else -> scheme.onSurfaceVariant
                    }

                    Column(
                        modifier = Modifier.weight(1f),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Box(
                            modifier = Modifier
                                .size(30.dp)
                                .clip(RoundedCornerShape(50.dp))
                                .background(circleColor),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                if (isDone) "✓" else "${index + 1}",
                                color = textColor,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }

                        Spacer(Modifier.height(6.dp))

                        Text(
                            label,
                            color = if (isDone || isActive) {
                                scheme.onSurface
                            } else {
                                scheme.onSurfaceVariant
                            },
                            fontSize = 10.5.sp,
                            fontWeight = if (isActive || isDone) {
                                FontWeight.SemiBold
                            } else {
                                FontWeight.Normal
                            },
                            maxLines = 1
                        )
                    }
                }
            }

            Spacer(Modifier.height(12.dp))

            Text(
                status,
                color = scheme.onSurfaceVariant,
                fontSize = 11.5.sp,
                lineHeight = 17.sp
            )
        }
    }
}
