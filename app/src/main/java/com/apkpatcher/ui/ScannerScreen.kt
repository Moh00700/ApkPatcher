package com.apkpatcher.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.AppInfo
import com.apkpatcher.analyzer.AppProfile
import com.apkpatcher.analyzer.EngineWorkflow
import com.apkpatcher.analyzer.TamperRisk
import com.apkpatcher.data.local.ScanRecord
import com.apkpatcher.patcher.ApkPatcher

@Composable
fun ScannerScreen(
    targetName: String?,
    isScanning: Boolean,
    isPatching: Boolean,
    patchStatus: String?,
    patchedApkPath: String?,
    patchReport: ApkPatcher.PatchReport? = null,
    errorMessage: String?,
    results: List<AnalysisResult>,
    profile: AppProfile? = null,
    plan: Map<String, ApkPatcher.PlannedPatch> = emptyMap(),
    appInfo: AppInfo? = null,
    tamperRisks: List<TamperRisk> = emptyList(),
    history: List<ScanRecord> = emptyList(),
    autoSelectAll: Boolean = true,
    saveHistory: Boolean = true,
    appVersion: String = "",
    scanKey: Long = 0,
    isHistoryView: Boolean = false,
    canReloadHistory: Boolean = false,
    onPickApk: () -> Unit,
    onCancelScan: () -> Unit,
    onAutoPatch: (List<AnalysisResult>) -> Unit,
    onInstall: () -> Unit,
    onReset: () -> Unit,
    onDismissError: () -> Unit,
    onOpenHistoryRecord: (ScanRecord) -> Unit = {},
    onRescanHistoryRecord: (ScanRecord) -> Unit = {},
    onReloadHistory: () -> Unit = {},
    onDeleteHistory: (Long) -> Unit = {},
    onClearHistory: () -> Unit = {},
    onAutoSelectAllChange: (Boolean) -> Unit = {},
    onSaveHistoryChange: (Boolean) -> Unit = {},
    onOpenInstallSettings: () -> Unit = {}
) {
    var showHistory by remember { mutableStateOf(false) }
    var showSettings by remember { mutableStateOf(false) }

    Scaffold(containerColor = Bg) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .background(Bg)
        ) {
            Header(
                onOpenHistory = { showHistory = true },
                onOpenSettings = { showSettings = true }
            )

            if (results.isEmpty() && !isScanning && !isHistoryView && tamperRisks.isEmpty() && errorMessage == null) {
                EmptyState(onPickApk)
            } else {
                ResultsContent(
                    targetName = targetName,
                    isScanning = isScanning,
                    isPatching = isPatching,
                    patchStatus = patchStatus,
                    patchedApkPath = patchedApkPath,
                    patchReport = patchReport,
                    errorMessage = errorMessage,
                    results = results,
                    profile = profile,
                    plan = plan,
                    appInfo = appInfo,
                    tamperRisks = tamperRisks,
                    autoSelectAll = autoSelectAll,
                    scanKey = scanKey,
                    isHistoryView = isHistoryView,
                    canReloadHistory = canReloadHistory,
                    onReloadHistory = onReloadHistory,
                    onCancelScan = onCancelScan,
                    onAutoPatch = onAutoPatch,
                    onInstall = onInstall,
                    onReset = onReset,
                    onDismissError = onDismissError
                )
            }
        }
    }

    if (showHistory) {
        HistoryDialog(
            records = history,
            onOpen = { rec ->
                showHistory = false
                onOpenHistoryRecord(rec)
            },
            onRescan = { rec ->
                showHistory = false
                onRescanHistoryRecord(rec)
            },
            onDelete = onDeleteHistory,
            onClear = onClearHistory,
            onDismiss = { showHistory = false }
        )
    }

    if (showSettings) {
        SettingsDialog(
            autoSelectAll = autoSelectAll,
            saveHistory = saveHistory,
            appVersion = appVersion,
            onAutoSelectAllChange = onAutoSelectAllChange,
            onSaveHistoryChange = onSaveHistoryChange,
            onOpenInstallSettings = {
                showSettings = false
                onOpenInstallSettings()
            },
            onDismiss = { showSettings = false }
        )
    }
}

@Composable
private fun Header(onOpenHistory: () -> Unit, onOpenSettings: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 20.dp, vertical = 16.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(40.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(Accent),
            contentAlignment = Alignment.Center
        ) {
            Text("AP", color = Color(0xFF00141A), fontWeight = FontWeight.Black, fontSize = 15.sp)
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(
                "APK PATCHER",
                color = TextMain,
                fontWeight = FontWeight.Bold,
                fontSize = 18.sp,
                letterSpacing = 1.sp
            )
            Text(
                "Premium gate tracer & patcher",
                color = TextMuted,
                fontSize = 12.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(Modifier.width(6.dp))
        HeaderChip("HIST", onOpenHistory)
        Spacer(Modifier.width(6.dp))
        HeaderChip("SET", onOpenSettings)
    }
}

@Composable
private fun HeaderChip(label: String, onClick: () -> Unit) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .background(SurfaceAlt)
            .clickable(onClick = onClick)
            .padding(horizontal = 9.dp, vertical = 7.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            label,
            color = TextMuted,
            fontWeight = FontWeight.Bold,
            fontSize = 9.5.sp,
            letterSpacing = 0.5.sp
        )
    }
}

@Composable
private fun EmptyState(onPickApk: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Text("◈", color = Accent, fontSize = 54.sp)
        Spacer(Modifier.height(16.dp))
        Text(
            "DEEP BYTECODE SCANNER",
            color = TextMain,
            fontWeight = FontWeight.Bold,
            fontSize = 20.sp,
            textAlign = TextAlign.Center
        )
        Spacer(Modifier.height(10.dp))
        Text(
            "Select an APK, .apks or .xapk to trace premium, VIP and Pro gates.",
            color = TextMuted,
            fontSize = 13.sp,
            textAlign = TextAlign.Center
        )
        Spacer(Modifier.height(24.dp))
        FeatureLine("App-own code only — SDKs are filtered out")
        FeatureLine("Ranked findings with the root gate highlighted")
        FeatureLine("Step-by-step patch instructions per match")
        FeatureLine("Auto-patch, sign and install")
        Spacer(Modifier.height(28.dp))
        Button(
            onClick = onPickApk,
            modifier = Modifier.fillMaxWidth().height(54.dp),
            shape = RoundedCornerShape(14.dp),
            colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = Color(0xFF00141A))
        ) {
            Text("SELECT TARGET APK / BUNDLE", fontWeight = FontWeight.Bold, letterSpacing = 0.5.sp)
        }
        Spacer(Modifier.height(12.dp))
        Text("Everything stays on your device", color = TextMuted, fontSize = 11.sp)
    }
}

@Composable
private fun FeatureLine(text: String) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text("•", color = Accent, fontSize = 16.sp)
        Spacer(Modifier.width(8.dp))
        Text(text, color = TextMuted, fontSize = 12.5.sp)
    }
}

@Composable
private fun ResultsContent(
    targetName: String?,
    isScanning: Boolean,
    isPatching: Boolean,
    patchStatus: String?,
    patchedApkPath: String?,
    patchReport: ApkPatcher.PatchReport?,
    errorMessage: String?,
    results: List<AnalysisResult>,
    profile: AppProfile?,
    plan: Map<String, ApkPatcher.PlannedPatch>,
    appInfo: AppInfo?,
    tamperRisks: List<TamperRisk>,
    autoSelectAll: Boolean,
    scanKey: Long,
    isHistoryView: Boolean,
    canReloadHistory: Boolean,
    onReloadHistory: () -> Unit,
    onCancelScan: () -> Unit,
    onAutoPatch: (List<AnalysisResult>) -> Unit,
    onInstall: () -> Unit,
    onReset: () -> Unit,
    onDismissError: () -> Unit
) {
    val selected = remember(scanKey) { mutableStateMapOf<String, Boolean>() }
    var query by remember(scanKey) { mutableStateOf("") }
    var typeFilter by remember(scanKey) { mutableStateOf<AnalysisResult.Type?>(null) }
    var pendingPatch by remember(scanKey) { mutableStateOf<List<AnalysisResult>?>(null) }
    val highRiskTamper = tamperRisks.any { it.severity == TamperRisk.Severity.HIGH }

    fun isSelected(r: AnalysisResult): Boolean =
        r.patchable && (selected[r.methodSignature] ?: autoSelectAll)

    val canPatch = !isHistoryView
    val selectedCount = if (canPatch) results.count { isSelected(it) } else 0
    val types = results.map { it.type }.distinct()
    val filtered = results.filter { r ->
        (typeFilter == null || r.type == typeFilter) &&
            (query.isBlank() ||
                r.location.contains(query, ignoreCase = true) ||
                r.description.contains(query, ignoreCase = true) ||
                r.evidence.any { it.contains(query, ignoreCase = true) })
    }

    Column(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        AppInfoCard(appInfo, targetName, results, isScanning)
        if (isHistoryView) {
            Spacer(Modifier.height(10.dp))
            HistoryNotice(canReloadHistory, onReloadHistory)
        }
        if (profile != null && profile.engine != AppProfile.Engine.ANDROID) {
            Spacer(Modifier.height(10.dp))
            ProfileBanner(profile)
            val workflow = profile.workflow
            if (workflow != null) {
                Spacer(Modifier.height(10.dp))
                EngineWorkflowCard(workflow)
            }
        }
        if (tamperRisks.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            TamperCard(tamperRisks)
        }
        Spacer(Modifier.height(12.dp))

        Row(Modifier.fillMaxWidth()) {
            Button(
                onClick = {
                    val chosen = results.filter { isSelected(it) }
                    if (highRiskTamper) pendingPatch = chosen else onAutoPatch(chosen)
                },
                enabled = canPatch && !isPatching && !isScanning && selectedCount > 0 &&
                    (profile?.dexPatchable ?: true),
                modifier = Modifier.weight(1f).height(50.dp),
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = Color(0xFF00141A))
            ) {
                Text(
                    when {
                        isPatching -> "PATCHING…"
                        isHistoryView -> "HISTORY VIEW"
                        else -> "AUTO-PATCH & SIGN ($selectedCount)"
                    },
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.5.sp
                )
            }
            Spacer(Modifier.width(8.dp))
            OutlinedButton(
                onClick = if (isScanning) onCancelScan else onReset,
                modifier = Modifier.height(50.dp),
                shape = RoundedCornerShape(12.dp)
            ) {
                Text(if (isScanning) "STOP" else "NEW", color = TextMuted, fontSize = 13.sp)
            }
        }

        if (isPatching) {
            Spacer(Modifier.height(10.dp))
            PatchProgress(patchStatus)
        }
        if (patchedApkPath != null) {
            Spacer(Modifier.height(10.dp))
            PatchedCard(patchedApkPath, onInstall)
        }
        if (patchReport != null) {
            Spacer(Modifier.height(10.dp))
            PatchReportCard(patchReport)
        }
        if (errorMessage != null) {
            Spacer(Modifier.height(10.dp))
            ErrorCard(errorMessage, onDismissError)
        }

        Spacer(Modifier.height(12.dp))
        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            modifier = Modifier.fillMaxWidth(),
            placeholder = { Text("Search class, method, evidence…", color = TextMuted, fontSize = 12.sp) },
            singleLine = true,
            shape = RoundedCornerShape(12.dp),
            textStyle = TextStyle(color = TextMain, fontSize = 12.5.sp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = Accent,
                unfocusedBorderColor = SurfaceAlt,
                cursorColor = Accent,
                focusedContainerColor = Surface,
                unfocusedContainerColor = Surface
            )
        )

        if (types.size > 1) {
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                verticalAlignment = Alignment.CenterVertically
            ) {
                FilterChipBox("ALL", Accent, typeFilter == null) { typeFilter = null }
                types.forEach { t ->
                    Spacer(Modifier.width(6.dp))
                    FilterChipBox(typeLabel(t), typeColor(t), typeFilter == t) {
                        typeFilter = if (typeFilter == t) null else t
                    }
                }
            }
        }

        Spacer(Modifier.height(12.dp))
        Text(
            if (isScanning) "TRACING CALL GRAPH · ${results.size} FOUND"
            else "FINDINGS · ${filtered.size}/${results.size}",
            color = TextMuted,
            fontSize = 11.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 1.sp
        )
        Spacer(Modifier.height(8.dp))

        LazyColumn(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            items(filtered) { r ->
                ResultCard(
                    r = r,
                    plan = plan[r.methodSignature],
                    selected = isSelected(r),
                    onToggleSelect = if (r.patchable && canPatch) {
                        { selected[r.methodSignature] = !isSelected(r) }
                    } else {
                        null
                    }
                )
            }
            if (filtered.isEmpty()) {
                item {
                    Text(
                        when {
                            isScanning -> "Tracing call graph…"
                            results.isEmpty() -> "No premium gate findings were detected in this scan."
                            else -> "No findings match the current search or filter."
                        },
                        color = TextMuted,
                        fontSize = 12.sp,
                        modifier = Modifier.fillMaxWidth().padding(vertical = 20.dp),
                        textAlign = TextAlign.Center
                    )
                }
            }
            item { Spacer(Modifier.height(16.dp)) }
        }
    }

    pendingPatch?.let { chosen ->
        TamperWarningDialog(
            risks = tamperRisks,
            onConfirm = {
                pendingPatch = null
                onAutoPatch(chosen)
            },
            onDismiss = { pendingPatch = null }
        )
    }
}

@Composable
private fun FilterChipBox(label: String, color: Color, active: Boolean, onClick: () -> Unit) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .background(if (active) color.copy(alpha = 0.22f) else SurfaceAlt)
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 6.dp)
    ) {
        Text(
            label,
            color = if (active) color else TextMuted,
            fontWeight = FontWeight.Bold,
            fontSize = 10.sp,
            letterSpacing = 0.5.sp
        )
    }
}

@Composable
private fun HistoryNotice(canReload: Boolean, onReload: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = Orange.copy(alpha = 0.10f))
    ) {
        Column(Modifier.fillMaxWidth().padding(12.dp)) {
            Text(
                "HISTORY VIEW · The APK is not loaded. Reload it to auto-patch, or tap NEW and select a file.",
                color = Orange,
                fontSize = 11.5.sp
            )
            Spacer(Modifier.height(8.dp))
            if (canReload) {
                Button(
                    onClick = onReload,
                    modifier = Modifier.fillMaxWidth().height(42.dp),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = Orange,
                        contentColor = Color(0xFF1A0E00)
                    )
                ) {
                    Text("RELOAD APK & SCAN", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                }
            } else {
                Text(
                    "No saved file link for this scan — tap NEW and select it again.",
                    color = TextMuted,
                    fontSize = 10.5.sp
                )
            }
        }
    }
}

@Composable
private fun ProfileBanner(profile: AppProfile) {
    val accent = if (profile.dexPatchable) Teal else Orange
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = accent.copy(alpha = 0.10f))
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "ENGINE",
                    color = accent,
                    fontWeight = FontWeight.Bold,
                    fontSize = 10.sp,
                    letterSpacing = 1.sp
                )
                Spacer(Modifier.weight(1f))
                Text(
                    profile.label.uppercase(),
                    color = accent,
                    fontWeight = FontWeight.Bold,
                    fontSize = 10.5.sp,
                    letterSpacing = 0.5.sp
                )
            }
            Spacer(Modifier.height(6.dp))
            Text(profile.summary, color = TextMain, fontSize = 12.5.sp)
            profile.notes.forEach { note ->
                Spacer(Modifier.height(5.dp))
                Row {
                    Text("•", color = accent, fontSize = 12.sp)
                    Spacer(Modifier.width(6.dp))
                    Text(note, color = TextMuted, fontSize = 11.5.sp)
                }
            }
        }
    }
}

@Composable
private fun EngineWorkflowCard(workflow: EngineWorkflow) {
    val accent = Teal
    val clipboard = LocalClipboardManager.current

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = SurfaceAlt)
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Text(
                "ENGINE WORKFLOW",
                color = accent,
                fontWeight = FontWeight.Bold,
                fontSize = 10.sp,
                letterSpacing = 1.sp
            )

            if (workflow.files.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                workflow.files.forEachIndexed { index, file ->
                    if (index > 0) Spacer(Modifier.height(6.dp))
                    Text(
                        file.role,
                        color = TextMain,
                        fontWeight = FontWeight.Bold,
                        fontSize = 11.5.sp
                    )
                    Text(
                        file.path,
                        color = accent,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.5.sp
                    )
                    val meta = listOf(file.detail, workflowSizeLabel(file.sizeBytes))
                        .filter { it.isNotBlank() }
                        .joinToString(" · ")
                    if (meta.isNotBlank()) {
                        Text(meta, color = TextMuted, fontSize = 10.5.sp)
                    }
                }
            }

            if (workflow.commands.isNotEmpty()) {
                Spacer(Modifier.height(10.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "COMMANDS",
                        color = accent,
                        fontWeight = FontWeight.Bold,
                        fontSize = 10.sp,
                        letterSpacing = 1.sp
                    )
                    Spacer(Modifier.weight(1f))
                    TextButton(
                        onClick = {
                            clipboard.setText(AnnotatedString(workflow.commands.joinToString("\n")))
                        }
                    ) {
                        Text("COPY", color = accent, fontWeight = FontWeight.Bold, fontSize = 10.5.sp)
                    }
                }
                workflow.commands.forEach { command ->
                    Box(
                        Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(Surface)
                            .padding(horizontal = 10.dp, vertical = 8.dp)
                    ) {
                        Text(
                            "$ $command",
                            color = TextMain,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.5.sp
                        )
                    }
                    Spacer(Modifier.height(4.dp))
                }
            }

            if (workflow.steps.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                Text(
                    "STEPS",
                    color = accent,
                    fontWeight = FontWeight.Bold,
                    fontSize = 10.sp,
                    letterSpacing = 1.sp
                )
                workflow.steps.forEachIndexed { index, step ->
                    Spacer(Modifier.height(5.dp))
                    Row {
                        Text(
                            "${index + 1}.",
                            color = accent,
                            fontWeight = FontWeight.Bold,
                            fontSize = 11.5.sp
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(step, color = TextMuted, fontSize = 11.5.sp)
                    }
                }
            }
        }
    }
}

@Composable
private fun PatchProgress(status: String?) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = SurfaceAlt)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = Accent)
            Spacer(Modifier.width(12.dp))
            Text(status ?: "Working…", color = TextMain, fontSize = 13.sp)
        }
    }
}

@Composable
private fun PatchedCard(path: String, onInstall: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = SurfaceAlt)
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Text(
                "PATCHED APK READY",
                color = Gold,
                fontWeight = FontWeight.Bold,
                fontSize = 12.sp,
                letterSpacing = 0.5.sp
            )
            Spacer(Modifier.height(4.dp))
            Text(
                path,
                color = TextMuted,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.5.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(10.dp))
            Button(
                onClick = onInstall,
                modifier = Modifier.fillMaxWidth().height(46.dp),
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(containerColor = Gold, contentColor = Color(0xFF1A1400))
            ) {
                Text("INSTALL PATCHED APK", fontWeight = FontWeight.Bold, fontSize = 13.sp)
            }
            Spacer(Modifier.height(6.dp))
            Text("Uninstall the original app first (different signature).", color = TextMuted, fontSize = 11.sp)
        }
    }
}

@Composable
private fun ErrorCard(message: String, onDismiss: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = SurfaceAlt)
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Text("ERROR", color = Red, fontWeight = FontWeight.Bold, fontSize = 12.sp)
            Spacer(Modifier.height(4.dp))
            Text(message, color = TextMain, fontSize = 12.sp)
            TextButton(onClick = onDismiss, modifier = Modifier.align(Alignment.End)) {
                Text("DISMISS", color = TextMuted, fontSize = 12.sp)
            }
        }
    }
}

@Composable
private fun ResultCard(
    r: AnalysisResult,
    plan: ApkPatcher.PlannedPatch? = null,
    selected: Boolean = true,
    onToggleSelect: (() -> Unit)? = null
) {
    var expanded by remember(r.methodSignature) { mutableStateOf(false) }
    val color = typeColor(r.type)
    val clipboard = LocalClipboardManager.current

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = Surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                TypeBadge(r.type, color)
                Spacer(Modifier.weight(1f))
                Text("${r.confidence}%", color = color, fontWeight = FontWeight.Bold, fontSize = 13.sp)
            }

            if (r.patchable && onToggleSelect != null) {
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .clickable { onToggleSelect() },
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Checkbox(
                        checked = selected,
                        onCheckedChange = { onToggleSelect() },
                        modifier = Modifier.size(24.dp),
                        colors = CheckboxDefaults.colors(
                            checkedColor = color,
                            uncheckedColor = TextMuted,
                            checkmarkColor = Color(0xFF04121A)
                        )
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        if (selected) "Included in auto-patch" else "Excluded — tap to include",
                        color = if (selected) TextMain else TextMuted,
                        fontSize = 11.5.sp
                    )
                }
            }

            Spacer(Modifier.height(10.dp))
            Text(
                r.location,
                color = TextMain,
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(6.dp))
            Text(r.description, color = TextMuted, fontSize = 12.5.sp)

            Spacer(Modifier.height(10.dp))
            LinearProgressIndicator(
                progress = r.confidence / 100f,
                modifier = Modifier.fillMaxWidth().height(3.dp).clip(RoundedCornerShape(2.dp)),
                color = color,
                trackColor = SurfaceAlt
            )

            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier.fillMaxWidth().clickable { expanded = !expanded },
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    when {
                        expanded -> "Hide patch steps"
                        r.patchable -> "How to patch"
                        else -> "Manual patch steps"
                    },
                    color = Accent,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.5.sp
                )
                Spacer(Modifier.weight(1f))
                Text(if (expanded) "▲" else "▼", color = Accent, fontSize = 11.sp)
            }

            if (expanded) {
                Spacer(Modifier.height(10.dp))

                if (plan != null) {
                    val pColor = if (plan.applicable) Green else Red
                    Box(
                        Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(pColor.copy(alpha = 0.10f))
                            .padding(10.dp)
                    ) {
                        Column {
                            Text(
                                if (plan.applicable) "PLANNED PATCH · ${plan.strategy.name}" else "MANUAL PATCH ONLY",
                                color = pColor,
                                fontWeight = FontWeight.Bold,
                                fontSize = 10.sp,
                                letterSpacing = 0.5.sp
                            )
                            Spacer(Modifier.height(3.dp))
                            Text(
                                plan.detail,
                                color = TextMuted,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.5.sp
                            )
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                }

                if (r.evidence.isNotEmpty()) {
                    Text(
                        "EVIDENCE",
                        color = TextMuted,
                        fontWeight = FontWeight.Bold,
                        fontSize = 10.sp,
                        letterSpacing = 1.sp
                    )
                    Spacer(Modifier.height(6.dp))
                    r.evidence.forEach { e ->
                        Box(
                            Modifier
                                .fillMaxWidth()
                                .padding(bottom = 4.dp)
                                .clip(RoundedCornerShape(6.dp))
                                .background(color.copy(alpha = 0.10f))
                                .padding(horizontal = 8.dp, vertical = 5.dp)
                        ) {
                            Text(
                                e,
                                color = color,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.5.sp,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Text(
                        "PATCH STEPS",
                        color = TextMuted,
                        fontWeight = FontWeight.Bold,
                        fontSize = 10.sp,
                        letterSpacing = 1.sp
                    )
                    Spacer(Modifier.height(6.dp))
                }

                r.steps.forEachIndexed { index, step ->
                    Row(Modifier.fillMaxWidth().padding(bottom = 6.dp)) {
                        Text(
                            "${index + 1}.",
                            color = Accent,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.5.sp,
                            modifier = Modifier.width(22.dp)
                        )
                        Text(step, color = TextMuted, fontSize = 12.sp)
                    }
                }
                if (r.patchHint.isNotBlank()) {
                    Spacer(Modifier.height(4.dp))
                    Box(
                        Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(SurfaceAlt)
                    ) {
                        Text(
                            r.patchHint,
                            color = Accent,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                }

                TextButton(onClick = { clipboard.setText(AnnotatedString(copyText(r))) }) {
                    Text(
                        "COPY STEPS",
                        color = Accent,
                        fontWeight = FontWeight.Bold,
                        fontSize = 11.5.sp
                    )
                }
            }
        }
    }
}

private fun copyText(r: AnalysisResult): String = buildString {
    appendLine("${r.type} · ${r.confidence}% · ${r.location}")
    appendLine(r.description)
    if (r.evidence.isNotEmpty()) {
        appendLine("Evidence: " + r.evidence.joinToString("; "))
    }
    r.steps.forEachIndexed { i, s -> appendLine("${i + 1}. $s") }
    if (r.patchHint.isNotBlank()) {
        appendLine("Hint: ${r.patchHint}")
    }
}

private fun workflowSizeLabel(bytes: Long): String {
    if (bytes <= 0L) return ""
    val kb = bytes / 1024.0
    return if (kb >= 1024.0) {
        val mb = kb / 1024.0
        val whole = mb.toLong()
        val tenth = ((mb - whole) * 10).toInt().coerceIn(0, 9)
        "$whole.$tenth MB"
    } else {
        "${kb.toLong().coerceAtLeast(1)} KB"
    }
}

@Composable
private fun TypeBadge(type: AnalysisResult.Type, color: Color) {
    Box(
        Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(color.copy(alpha = 0.14f))
            .padding(horizontal = 8.dp, vertical = 3.dp)
    ) {
        Text(
            typeLabel(type),
            color = color,
            fontWeight = FontWeight.Bold,
            fontSize = 10.sp,
            letterSpacing = 0.5.sp
        )
    }
}

private fun typeLabel(type: AnalysisResult.Type): String = when (type) {
    AnalysisResult.Type.ROOT_GATE -> "ROOT GATE"
    AnalysisResult.Type.BILLING_GATE -> "BILLING GATE"
    AnalysisResult.Type.PREF_GATE -> "PREFS GATE"
    AnalysisResult.Type.NETWORK_VERIFY -> "NETWORK CHECK"
    AnalysisResult.Type.FLAG_TOGGLE -> "FLAG TOGGLE"
    AnalysisResult.Type.BRANCH_GATE -> "BRANCH GATE"
    AnalysisResult.Type.OBSCURED_LOGIC -> "OBFUSCATED"
    AnalysisResult.Type.PREMIUM_CHECK -> "PREMIUM CHECK"
    AnalysisResult.Type.LICENSE_GATE -> "LICENSE GATE"
    AnalysisResult.Type.COROUTINE_GATE -> "COROUTINES / FLOW"
    AnalysisResult.Type.ENCRYPTED_CONFIG -> "ENCRYPTED CONFIG"
    AnalysisResult.Type.WEB_GATE -> "WEB / JS GATE"
    AnalysisResult.Type.HERMES_GATE -> "HERMES BYTECODE"
    AnalysisResult.Type.NATIVE_GATE -> "NATIVE GATE"
    AnalysisResult.Type.RESOURCE_GATE -> "PAYWALL COPY"
    AnalysisResult.Type.UNITY_METADATA -> "UNITY METADATA"
    AnalysisResult.Type.FLUTTER_SNAPSHOT -> "FLUTTER DART"
    AnalysisResult.Type.XAMARIN_ASSEMBLY -> "XAMARIN .NET"
    AnalysisResult.Type.GODOT_SCRIPT -> "GODOT PCK"
    AnalysisResult.Type.UNREAL_PAK -> "UNREAL PAK"
}

private fun typeColor(type: AnalysisResult.Type): Color = when (type) {
    AnalysisResult.Type.ROOT_GATE -> Gold
    AnalysisResult.Type.BILLING_GATE -> Purple
    AnalysisResult.Type.PREF_GATE -> Teal
    AnalysisResult.Type.NETWORK_VERIFY -> Red
    AnalysisResult.Type.FLAG_TOGGLE -> Green
    AnalysisResult.Type.BRANCH_GATE -> Blue
    AnalysisResult.Type.OBSCURED_LOGIC -> Orange
    AnalysisResult.Type.PREMIUM_CHECK -> Accent
    AnalysisResult.Type.LICENSE_GATE -> Blue
    AnalysisResult.Type.COROUTINE_GATE -> Teal
    AnalysisResult.Type.ENCRYPTED_CONFIG -> Orange
    AnalysisResult.Type.WEB_GATE -> Pink
    AnalysisResult.Type.HERMES_GATE -> Indigo
    AnalysisResult.Type.NATIVE_GATE -> Purple
    AnalysisResult.Type.RESOURCE_GATE -> Gold
    AnalysisResult.Type.UNITY_METADATA -> Green
    AnalysisResult.Type.FLUTTER_SNAPSHOT -> Blue
    AnalysisResult.Type.XAMARIN_ASSEMBLY -> Teal
    AnalysisResult.Type.GODOT_SCRIPT -> Orange
    AnalysisResult.Type.UNREAL_PAK -> Lime
}
