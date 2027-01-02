package com.apkpatcher.ui
import com.apkpatcher.ui.theme.JetBrainsMonoFontFamily
import com.apkpatcher.ui.theme.TnumTextStyle

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import kotlinx.coroutines.launch
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.material3.rememberSwipeToDismissBoxState
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.material3.SwipeToDismissBoxValue
import androidx.compose.material3.SwipeToDismissBox
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.apkpatcher.InstalledAppItem
import androidx.compose.ui.res.stringResource
import com.apkpatcher.R
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.AppInfo
import com.apkpatcher.analyzer.AppProfile
import androidx.core.net.toUri
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun BatchQueueCard(
    items: List<BatchItem>,
    running: Boolean,
    onPickFiles: () -> Unit,
    onRun: () -> Unit,
    onCancel: () -> Unit,
    onRemove: (String) -> Unit,
    onClear: () -> Unit,
    snackbarHostState: SnackbarHostState
) {
    val scheme = MaterialTheme.colorScheme
    val batchScope = rememberCoroutineScope()
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, scheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    stringResource(R.string.batch_title),
                    color = scheme.onSurfaceVariant,
                    fontWeight = FontWeight.Normal,
                    fontSize = 12.sp,
                    letterSpacing = 1.sp,
                    modifier = Modifier.weight(1f)
                )
                TextButton(onClick = onPickFiles, enabled = !running) {
                    Text(stringResource(R.string.batch_add_files), color = scheme.primary, fontWeight = FontWeight.Normal, fontSize = 12.sp)
                }
            }
            if (items.isEmpty()) {
                Text(
                    stringResource(R.string.batch_empty_hint),
                    color = scheme.onSurfaceVariant,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp
                )
            } else {
                items.forEach { item ->
                    val removedMsg = stringResource(R.string.history_deleted_snackbar, item.fileName)
                    val batchDismissState = rememberSwipeToDismissBoxState(
                        confirmValueChange = { value ->
                            if (value == SwipeToDismissBoxValue.EndToStart &&
                                item.status != BatchItemStatus.RUNNING
                            ) {
                                onRemove(item.id)
                                batchScope.launch { snackbarHostState.showSnackbar(removedMsg) }
                                false
                            } else {
                                false
                            }
                        }
                    )
                    SwipeToDismissBox(
                        state = batchDismissState,
                        enableDismissFromStartToEnd = false,
                        backgroundContent = {
                            Box(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(scheme.errorContainer),
                                contentAlignment = Alignment.CenterEnd
                            ) {
                                TrashIcon(
                                    color = scheme.onErrorContainer,
                                    modifier = Modifier.padding(end = 14.dp).size(18.dp)
                                )
                            }
                        }
                    ) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        val (label, statusColor) = when (item.status) {
                            BatchItemStatus.QUEUED -> "Queued" to scheme.onSurfaceVariant
                            BatchItemStatus.RUNNING -> "Running" to scheme.primary
                            BatchItemStatus.DONE -> "Done" to greenColor()
                            BatchItemStatus.FAILED -> "Failed" to redColor()
                            BatchItemStatus.SKIPPED -> "Skipped" to orangeColor()
                        }
                        Column(Modifier.weight(1f)) {
                            Text(
                                item.fileName,
                                color = scheme.onSurface,
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.Medium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                listOfNotNull(label, item.detail).joinToString(" · "),
                                color = statusColor,
                                fontSize = 11.sp
                            )
                        }
                        if (item.status != BatchItemStatus.RUNNING) {
                            val removeCd = stringResource(R.string.widget_remove_batch_cd)
                            TextButton(
                                onClick = { onRemove(item.id) },
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .semantics { contentDescription = removeCd }
                            ) {
                                CloseIcon(color = scheme.onSurfaceVariant, modifier = Modifier.size(16.dp))
                            }
                        }
                    }
                    }
                }
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (running) {
                        Button(
                            onClick = onCancel,
                            modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                            shape = RoundedCornerShape(28.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = scheme.errorContainer,
                                contentColor = scheme.error
                            )
                        ) {
                            Text(stringResource(R.string.batch_stop), fontWeight = FontWeight.Normal, fontSize = 12.5.sp)
                        }
                    } else {
                        Button(
                            onClick = onRun,
                            enabled = items.any { it.status == BatchItemStatus.QUEUED },
                            modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                            shape = RoundedCornerShape(28.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = scheme.primary,
                                contentColor = scheme.onPrimary
                            )
                        ) {
                            Text(stringResource(R.string.batch_run), fontWeight = FontWeight.Normal, fontSize = 12.5.sp)
                        }
                    }
                    OutlinedButton(
                        onClick = onClear,
                        enabled = !running && items.isNotEmpty(),
                        modifier = Modifier.heightIn(min = 44.dp),
                        shape = RoundedCornerShape(28.dp)
                    ) {
                        Text(stringResource(R.string.batch_clear), fontSize = 12.5.sp)
                    }
                }
            }
        }
    }
}

/**
 * Compact dashboard identity and primary action. Kept separate from ImportCard
 * so the existing import flows and accessibility labels remain unchanged.
 */
@Composable
private fun DashboardWelcomeCard(
    hasCurrent: Boolean,
    isScanning: Boolean,
    isImporting: Boolean,
    onPickApk: () -> Unit,
    onPickInstalled: () -> Unit,
    onPickMergeBundle: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val busy = isScanning || isImporting

    val status = when {
        isScanning -> "ANALYZING"
        isImporting -> "IMPORTING"
        hasCurrent -> "APP LOADED"
        else -> "READY TO START"
    }

    androidx.compose.material3.Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(26.dp),
        colors = CardDefaults.cardColors(
            containerColor = scheme.surface
        ),
        border = BorderStroke(
            1.dp,
            scheme.outlineVariant.copy(alpha = 0.8f)
        )
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(
                    Brush.linearGradient(
                        listOf(
                            scheme.primary.copy(alpha = 0.20f),
                            scheme.tertiary.copy(alpha = 0.10f),
                            scheme.surface
                        )
                    )
                )
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(
                    modifier = Modifier.weight(1f)
                ) {
                    Text(
                        "APK PATCHER",
                        color = scheme.primary,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 1.8.sp
                    )

                    Spacer(Modifier.height(5.dp))

                    Text(
                        "Your APK.\nYour control.",
                        color = scheme.onSurface,
                        style = MaterialTheme.typography.headlineMedium.copy(
                            fontWeight = FontWeight.ExtraBold,
                            lineHeight = 32.sp
                        )
                    )
                }

                Column(
                    horizontalAlignment = Alignment.End
                ) {
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(50.dp))
                            .background(
                                scheme.primary.copy(alpha = 0.13f)
                            )
                            .padding(
                                horizontal = 11.dp,
                                vertical = 7.dp
                            ),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            status,
                            color = scheme.primary,
                            fontSize = 9.sp,
                            fontWeight = FontWeight.Bold,
                            letterSpacing = 0.5.sp
                        )
                    }

                    if (busy) {
                        Spacer(Modifier.height(8.dp))
                        CircularProgressIndicator(
                            modifier = Modifier.size(19.dp),
                            strokeWidth = 2.dp,
                            color = scheme.primary
                        )
                    }
                }
            }

            Text(
                "Inspect packages, understand their structure, " +
                    "and apply carefully reviewed changes.",
                color = scheme.onSurfaceVariant,
                fontSize = 13.sp,
                lineHeight = 19.sp
            )

            Button(
                onClick = onPickApk,
                enabled = !busy,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(54.dp),
                shape = RoundedCornerShape(16.dp)
            ) {
                Text(
                    if (busy) "Please wait…" else "Choose APK file",
                    fontWeight = FontWeight.Bold,
                    fontSize = 14.sp
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(9.dp)
            ) {
                OutlinedButton(
                    onClick = onPickInstalled,
                    enabled = !busy,
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 49.dp),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Text(
                        "Installed app",
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1
                    )
                }

                OutlinedButton(
                    onClick = onPickMergeBundle,
                    enabled = !busy,
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 49.dp),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Text(
                        "Split bundle",
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1
                    )
                }
            }

            Text(
                "APK  ·  APKS  ·  XAPK  ·  Installed apps",
                color = scheme.onSurfaceVariant.copy(alpha = 0.8f),
                fontSize = 10.5.sp,
                letterSpacing = 0.3.sp
            )
        }
    }
}

@Composable
internal fun StartContent(
    targetName: String?,
    isImporting: Boolean,
    isScanning: Boolean,
    hasScanned: Boolean,
    errorMessage: String?,
    appInfo: AppInfo?,
    results: List<AnalysisResult>,
    profile: AppProfile?,
    isHistoryView: Boolean,
    onPickApk: () -> Unit,
    onPickMergeBundle: () -> Unit = {},
    onDismissError: () -> Unit,
    onOpenCurrent: () -> Unit,
    installedApps: List<InstalledAppItem> = emptyList(),
    isLoadingInstalledApps: Boolean = false,
    onLoadInstalledApps: () -> Unit = {},
    onPickInstalledApp: (String) -> Unit = {},
    splits: List<com.apkpatcher.util.SplitChoice> = emptyList(),
    onToggleSplit: (String, Boolean) -> Unit = { _, _ -> },
    batchItems: List<BatchItem> = emptyList(),
    batchRunning: Boolean = false,
    onPickBatchFiles: () -> Unit = {},
    onRunBatch: () -> Unit = {},
    onCancelBatch: () -> Unit = {},
    onRemoveBatchItem: (String) -> Unit = {},
    onClearBatch: () -> Unit = {},
    updateWatchAlerts: List<UpdateAlert> = emptyList(),
    availableUpdate: AvailableUpdate? = null,
    appVersion: String = "",
    showOnboarding: Boolean = false,
    onDismissOnboarding: () -> Unit = {}
) {
    var showInstalledPicker by rememberSaveable { mutableStateOf(false) }
    val snackbarHostState = remember { SnackbarHostState() }
    var showSplitPicker by rememberSaveable { mutableStateOf(false) }
    var showCapabilityMatrix by rememberSaveable { mutableStateOf(false) }
    val hasCurrent = targetName != null || appInfo != null || results.isNotEmpty() ||
        isImporting || isScanning || isHistoryView
    Box(modifier = Modifier.fillMaxSize()) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 4.dp)
    ) {
        if (showOnboarding) {
            item {
            AppCard {
                Column(Modifier.fillMaxWidth().padding(18.dp)) {
                    Text(
                        stringResource(R.string.onboarding_title),
                        color = MaterialTheme.colorScheme.onSurface,
                        style = MaterialTheme.typography.titleLarge.copy(
                            fontSize = 20.sp, fontWeight = FontWeight.Bold
                        )
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        stringResource(R.string.onboarding_body),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 13.5.sp,
                        lineHeight = 19.sp
                    )
                    Spacer(Modifier.height(12.dp))
                    Text(stringResource(R.string.onboarding_step1), color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
                    Spacer(Modifier.height(4.dp))
                    Text(stringResource(R.string.onboarding_step2), color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
                    Spacer(Modifier.height(4.dp))
                    Text(stringResource(R.string.onboarding_step3), color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
                    Spacer(Modifier.height(16.dp))
                    AppPrimaryButton(
                        text = stringResource(R.string.onboarding_start),
                        onClick = onDismissOnboarding
                    )
                }
            }
            Spacer(Modifier.height(16.dp))
            }
        }
        item {
            DashboardWelcomeCard(
                hasCurrent = hasCurrent,
                isScanning = isScanning,
                isImporting = isImporting,
                onPickApk = onPickApk,
                onPickInstalled = {
                    showInstalledPicker = true
                    onLoadInstalledApps()
                },
                onPickMergeBundle = onPickMergeBundle
            )

            if (errorMessage != null) {
                Spacer(Modifier.height(10.dp))
                ErrorCard(errorMessage, onDismissError)
            }

            Spacer(Modifier.height(16.dp))
        }
        item {
        Spacer(Modifier.height(16.dp))
        LoadedAppInfoCard(
            targetName = targetName,
            isImporting = isImporting,
            isScanning = isScanning,
            hasScanned = hasScanned,
            appInfo = appInfo,
            results = results,
            profile = profile,
            isHistoryView = isHistoryView,
            hasCurrent = hasCurrent,
            onOpenCurrent = onOpenCurrent
        )
        if (splits.isNotEmpty()) {
            Spacer(Modifier.height(12.dp))
            OutlinedButton(
                onClick = { showSplitPicker = true },
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                shape = RoundedCornerShape(28.dp)
            ) {
                Text(
                    stringResource(R.string.start_choose_splits, splits.count { !it.excluded }, splits.size),
                    fontWeight = FontWeight.Medium,
                    fontSize = 13.sp
                )
            }
        }
        }
        item {
        if (availableUpdate != null) {
            Spacer(Modifier.height(12.dp))
            val updateContext = androidx.compose.ui.platform.LocalContext.current
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                border = BorderStroke(1.dp, greenColor().copy(alpha = 0.5f)),
                colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            stringResource(R.string.start_update_available, availableUpdate.version),
                            color = MaterialTheme.colorScheme.onSurface,
                            fontWeight = FontWeight.Medium,
                            fontSize = 13.sp
                        )
                        Text(
                            stringResource(R.string.start_update_yours, appVersion),
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontSize = 11.5.sp
                        )
                    }
                    TextButton(onClick = {
                        availableUpdate.url?.let { url ->
                            updateContext.startActivity(
                                android.content.Intent(
                                    android.content.Intent.ACTION_VIEW,
                                    url.toUri()
                                )
                            )
                        }
                    }) {
                        Text(stringResource(R.string.action_open), color = greenColor(), fontWeight = FontWeight.Normal, fontSize = 12.sp)
                    }
                }
            }
        }
        }
        item {
        if (updateWatchAlerts.isNotEmpty()) {
            Spacer(Modifier.height(12.dp))
            OutlinedCard(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                border = BorderStroke(1.dp, orangeColor().copy(alpha = 0.5f)),
                colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(Modifier.fillMaxWidth().padding(14.dp)) {
                    Text(
                        stringResource(R.string.start_updates_available),
                        color = orangeColor(),
                        fontWeight = FontWeight.Normal,
                        fontSize = 12.sp,
                        letterSpacing = 1.sp
                    )
                    Spacer(Modifier.height(6.dp))
                    updateWatchAlerts.forEach { alert ->
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                stringResource(R.string.start_update_line, alert.label ?: alert.packageName, alert.savedVersionName ?: alert.savedVersionCode?.toString() ?: "—", alert.installedVersionName ?: "—"),
                                color = MaterialTheme.colorScheme.onSurface,
                                fontSize = 12.5.sp,
                                modifier = Modifier.weight(1f)
                            )
                            TextButton(onClick = { onPickInstalledApp(alert.packageName) }) {
                                Text(stringResource(R.string.action_open), color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.Normal, fontSize = 12.sp)
                            }
                        }
                    }
                }
            }
        }
        }
        item {
        Spacer(Modifier.height(12.dp))
        BatchQueueCard(
            items = batchItems,
            running = batchRunning,
            onPickFiles = onPickBatchFiles,
            onRun = onRunBatch,
            onCancel = onCancelBatch,
            onRemove = onRemoveBatchItem,
            onClear = onClearBatch,
            snackbarHostState = snackbarHostState
        )
        }
        item {
        Spacer(Modifier.height(22.dp))
        SectionLabel("What it does")
        Spacer(Modifier.height(10.dp))
        CapabilitiesCard(onOpenMatrix = { showCapabilityMatrix = true })
        Spacer(Modifier.height(24.dp))
        }
    }
    SnackbarHost(
        hostState = snackbarHostState,
        modifier = Modifier
            .align(Alignment.BottomCenter)
            .padding(horizontal = 16.dp, vertical = 8.dp)
    )
    }
    if (showCapabilityMatrix) {
        CapabilityMatrixDialog(onDismiss = { showCapabilityMatrix = false })
    }
    if (showSplitPicker) {
        SplitPickerDialog(
            splits = splits,
            onToggleSplit = onToggleSplit,
            onDismiss = { showSplitPicker = false }
        )
    }
    if (showInstalledPicker) {
        InstalledAppPickerDialog(
            apps = installedApps,
            loading = isLoadingInstalledApps,
            onDismiss = { showInstalledPicker = false },
            onPick = { pkg ->
                showInstalledPicker = false
                onPickInstalledApp(pkg)
            }
        )
    }
}

@Composable
internal fun NoScanContent(
    title: String,
    message: String,
    onPickApk: () -> Unit,
    onOpenStart: () -> Unit,
    errorMessage: String? = null,
    onDismissError: () -> Unit = {}
) {
    val scheme = MaterialTheme.colorScheme
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 8.dp)
    ) {
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
        ) {
            Column(Modifier.fillMaxWidth().padding(18.dp)) {
                Text(
                    title,
                    color = scheme.onSurface,
                    style = MaterialTheme.typography.titleLarge.copy(
                        fontSize = 20.sp, fontWeight = FontWeight.Bold
                    )
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    message,
                    color = scheme.onSurfaceVariant,
                    fontSize = 13.5.sp,
                    lineHeight = 19.sp
                )
                Spacer(Modifier.height(16.dp))
                Button(
                    onClick = onPickApk,
                    modifier = Modifier.fillMaxWidth().height(52.dp),
                    shape = RoundedCornerShape(28.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = scheme.primary,
                        contentColor = scheme.onPrimary
                    )
                ) {
                    Text(stringResource(R.string.choose_apk_or_bundle), fontWeight = FontWeight.Medium, fontSize = 14.sp)
                }
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = onOpenStart,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    shape = RoundedCornerShape(28.dp)
                ) {
                    Text(
                        stringResource(R.string.start_go_to_start),
                        color = scheme.onSurfaceVariant,
                        fontWeight = FontWeight.Normal,
                        fontSize = 12.5.sp
                    )
                }
                if (errorMessage != null) {
                    Spacer(Modifier.height(12.dp))
                    ErrorCard(errorMessage, onDismissError)
                }
            }
        }
    }
}

@Composable
private fun ImportCard(
    onPickApk: () -> Unit,
    onPickInstalled: () -> Unit = {},
    onPickMergeBundle: () -> Unit = {}
) {
    val scheme = MaterialTheme.colorScheme
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, scheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(18.dp)) {
            Text(
                modifier = Modifier.semantics { heading() },
                text = stringResource(R.string.start_import_from_apk),
                color = scheme.onSurface,
                style = MaterialTheme.typography.titleLarge.copy(
                    fontSize = 20.sp, fontWeight = FontWeight.Bold
                )
            )
            Spacer(Modifier.height(6.dp))
            Text(
                stringResource(R.string.start_import_hint),
                color = scheme.onSurfaceVariant,
                fontSize = 13.5.sp,
                lineHeight = 19.sp
            )
            Spacer(Modifier.height(16.dp))
            Button(
                onClick = onPickApk,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(54.dp),
                shape = RoundedCornerShape(28.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = scheme.primary,
                    contentColor = scheme.onPrimary
                )
            ) {
                Text(stringResource(R.string.choose_apk_or_bundle), fontWeight = FontWeight.Medium, fontSize = 14.5.sp)
            }
            Spacer(Modifier.height(10.dp))
            OutlinedButton(
                onClick = onPickInstalled,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp),
                shape = RoundedCornerShape(28.dp)
            ) {
                Text(stringResource(R.string.start_pick_installed), fontWeight = FontWeight.Medium, fontSize = 13.5.sp)
            }
            Spacer(Modifier.height(10.dp))
            OutlinedButton(
                onClick = onPickMergeBundle,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp),
                shape = RoundedCornerShape(28.dp)
            ) {
                Text(stringResource(R.string.start_merge_bundle), fontWeight = FontWeight.Medium, fontSize = 13.5.sp)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun InstalledAppPickerDialog(
    apps: List<InstalledAppItem>,
    loading: Boolean,
    onDismiss: () -> Unit,
    onPick: (String) -> Unit
) {
    var query by remember { mutableStateOf("") }
    val visible = apps.filter { app ->
        val q = query.trim().lowercase()
        q.isEmpty() || app.label.lowercase().contains(q) || app.packageName.lowercase().contains(q)
    }
    val scheme = MaterialTheme.colorScheme
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ) {
        Column(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
        ) {
            Text(
                stringResource(R.string.start_pick_installed),
                color = scheme.onSurface,
                style = MaterialTheme.typography.titleLarge.copy(
                    fontSize = 18.sp, fontWeight = FontWeight.Bold
                )
            )
            Spacer(Modifier.height(12.dp))
            Column(Modifier.fillMaxWidth().heightIn(max = 520.dp)) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text(stringResource(R.string.start_search_installed_hint), fontSize = 12.sp) },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    trailingIcon = searchClearIcon(query) { query = "" }
                )
                Spacer(Modifier.height(10.dp))
                if (loading) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = scheme.primary
                        )
                        Spacer(Modifier.width(10.dp))
                        Text(
                            stringResource(R.string.start_loading_installed),
                            color = scheme.onSurfaceVariant,
                            fontSize = 12.5.sp
                        )
                    }
                } else if (visible.isEmpty()) {
                    Text(
                        if (apps.isEmpty()) {
                            stringResource(R.string.start_no_launchable)
                        } else {
                            stringResource(R.string.start_no_installed_match, query)
                        },
                        color = scheme.onSurfaceVariant,
                        fontSize = 12.5.sp,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )
                } else {
                    LazyColumn(
                        modifier = Modifier.fillMaxWidth().heightIn(max = 380.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        items(visible, key = { it.packageName }) { app ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(12.dp))
                                    .clickable { onPick(app.packageName) }
                                    .padding(10.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(40.dp)
                                        .clip(RoundedCornerShape(12.dp))
                                        .background(scheme.primary.copy(alpha = 0.12f)),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(
                                        app.label.take(1).uppercase(java.util.Locale.getDefault()),
                                        color = scheme.primary,
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 15.sp
                                    )
                                }
                                Spacer(Modifier.width(10.dp))
                                Column(Modifier.weight(1f)) {
                                    Text(
                                        app.label,
                                        color = scheme.onSurface,
                                        fontWeight = FontWeight.Medium,
                                        fontSize = 13.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        app.packageName,
                                        color = scheme.onSurfaceVariant,
                                        fontFamily = JetBrainsMonoFontFamily,
                                        fontSize = 10.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    workflowSizeLabel(app.sizeBytes),
                                    color = scheme.onSurfaceVariant,
                                    fontSize = 10.sp
                                )
                            }
                        }
                    }
                }
            }
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End
            ) {
                TextButton(onClick = onDismiss) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
            Spacer(Modifier.height(12.dp))
        }
    }
}

@Composable
private fun LoadedAppInfoCard(
    targetName: String?,
    isImporting: Boolean,
    isScanning: Boolean,
    hasScanned: Boolean,
    appInfo: AppInfo?,
    results: List<AnalysisResult>,
    profile: AppProfile?,
    isHistoryView: Boolean,
    hasCurrent: Boolean,
    onOpenCurrent: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val showCurrent = hasCurrent || isImporting
    val title = when {
        isImporting -> targetName?.takeIf { it.isNotBlank() } ?: "Loading APK info\u2026"
        hasCurrent -> appInfo?.label?.takeIf { it.isNotBlank() }
            ?: targetName
            ?: if (isScanning) "Scanning APK\u2026" else "Loaded APK"
        else -> "No app loaded yet"
    }
    val iconBitmap = remember(showCurrent, appInfo?.icon) {
        (if (showCurrent) appInfo?.icon else null)?.asImageBitmap()
    }
    val canOpen = !isImporting && hasCurrent
    val packageName = if (showCurrent) appInfo?.packageName else null
    val versionName = if (showCurrent) appInfo?.versionName else null
    val versionCode = if (showCurrent) appInfo?.versionCode else null
    val versionText = versionName?.let { v ->
        versionCode?.let { c -> "v$v ($c)" } ?: "v$v"
    }
    val minSdk = appInfo?.minSdk?.toString() ?: "?"
    val targetSdk = appInfo?.targetSdk?.toString() ?: "?"
    val apiText = if (showCurrent && (appInfo?.minSdk != null || appInfo?.targetSdk != null)) {
        "SDK $minSdk\u2192$targetSdk"
    } else {
        null
    }
    val splitCount = appInfo?.splitCount ?: 0
    val splitText = if (showCurrent && splitCount > 0) "$splitCount splits" else null
    val metaParts = listOfNotNull(versionText, apiText, splitText).joinToString(" · ")
    val findingCount = if (hasCurrent) results.size else 0
    val patchableCount = if (hasCurrent) results.count { isAutoPatchable(it, profile) } else 0
    val statsText = when {
        isImporting -> "Loading app info\u2026"
        isScanning -> "Scanning\u2026 $findingCount findings so far"
        hasCurrent && isHistoryView -> "$findingCount findings · $patchableCount patchable · history view"
        hasCurrent && !hasScanned -> "Info loaded · scan to look for gates"
        hasCurrent -> "$findingCount findings · $patchableCount patchable"
        else -> "Import an APK above to see its info here."
    }
    val fileName = if (showCurrent) targetName else null

    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, scheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    stringResource(R.string.start_loaded_info),
                    color = scheme.onSurfaceVariant,
                    fontWeight = FontWeight.Normal,
                    fontSize = 12.sp,
                    letterSpacing = 1.sp,
                    modifier = Modifier.weight(1f)
                )
                if (isImporting || isScanning) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(14.dp),
                        strokeWidth = 2.dp,
                        color = scheme.primary
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        if (isImporting) "LOADING" else "SCANNING",
                        color = scheme.primary,
                        fontWeight = FontWeight.Normal,
                        fontSize = 10.sp,
                        letterSpacing = 0.8.sp
                    )
                }
            }
            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.Top
            ) {
                if (iconBitmap != null) {
                    Image(
                        bitmap = iconBitmap,
                        contentDescription = null,
                        modifier = Modifier
                            .size(56.dp)
                            .clip(RoundedCornerShape(12.dp)),
                        contentScale = ContentScale.Crop
                    )
                } else {
                    Box(
                        modifier = Modifier
                            .size(56.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(scheme.surfaceVariant),
                        contentAlignment = Alignment.Center
                    ) {
                        if (canOpen) {
                            Text(
                                title.take(1).uppercase(Locale.getDefault()),
                                color = scheme.primary,
                                fontWeight = FontWeight.Bold,
                                fontSize = 20.sp
                            )
                        } else {
                            ShieldIcon(color = scheme.primary, ok = true, modifier = Modifier.size(28.dp))
                        }
                    }
                }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        title,
                        color = scheme.onSurface,
                        fontWeight = FontWeight.Bold,
                        fontSize = 16.sp,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    if (!packageName.isNullOrBlank()) {
                        Spacer(Modifier.height(2.dp))
                        Text(
                            packageName,
                            color = scheme.onSurfaceVariant,
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 10.5.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    if (metaParts.isNotBlank()) {
                        Spacer(Modifier.height(3.dp))
                        Text(
                            metaParts,
                            color = scheme.onSurfaceVariant,
                            fontSize = 11.5.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(Modifier.height(3.dp))
                    Text(
                        statsText, style = TnumTextStyle,
                        color = when {
                            isImporting || isScanning -> scheme.primary
                            hasScanned && patchableCount > 0 -> greenColor()
                            else -> scheme.onSurfaceVariant
                        },
                        fontWeight = if (canOpen) FontWeight.SemiBold else FontWeight.Normal,
                        fontSize = 12.sp
                    )
                    if (hasCurrent && profile != null && profile.engine != AppProfile.Engine.ANDROID) {
                        Spacer(Modifier.height(3.dp))
                        Text(
                            stringResource(R.string.start_profile_line, profile.label, profile.summary),
                            color = scheme.onSurfaceVariant,
                            fontSize = 10.5.sp,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    if (!fileName.isNullOrBlank() && fileName != title) {
                        Spacer(Modifier.height(3.dp))
                        Text(
                            fileName,
                            color = scheme.onSurfaceVariant,
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 10.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
            Button(
                onClick = onOpenCurrent,
                enabled = canOpen,
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                shape = RoundedCornerShape(28.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = scheme.primary,
                    contentColor = scheme.onPrimary,
                    disabledContainerColor = scheme.surfaceVariant.copy(alpha = 0.35f),
                    disabledContentColor = scheme.onSurfaceVariant
                )
            ) {
                Text(stringResource(R.string.action_open), fontWeight = FontWeight.Medium, fontSize = 13.5.sp)
            }
        }
    }
}

@Composable
private fun CapabilitiesCard(onOpenMatrix: () -> Unit = {}) {
    val scheme = MaterialTheme.colorScheme
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, scheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
            CapabilityRow("Gate tracing", "Finds premium, billing and VIP gates, with evidence", greenColor()) {
                SearchIcon(color = it, modifier = Modifier.size(22.dp))
            }
            CapabilityDivider()
            CapabilityRow(
                "Many app types",
                "Android, React Native, Unity, Flutter, .NET and more. Tap to open the full capability matrix.",
                tealColor(),
                onClick = onOpenMatrix
            ) {
                GearIcon(color = it, modifier = Modifier.size(22.dp))
            }
            CapabilityDivider()
            CapabilityRow("Step-by-step fixes", "Exact steps for findings that cannot be auto-patched", blueColor()) {
                ListCheckIcon(color = it, modifier = Modifier.size(22.dp))
            }
            CapabilityDivider()
            CapabilityRow("Patch \u00b7 Rename \u00b7 Install", "Auto-patches gates, renames, changes package ID, signs and installs", purpleColor()) {
                WrenchIcon(color = it, modifier = Modifier.size(22.dp))
            }
        }
    }
}

@Composable
private fun CapabilityRow(
    title: String,
    subtitle: String,
    accent: Color,
    onClick: (() -> Unit)? = null,
    icon: @Composable (Color) -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    var rowModifier = Modifier.fillMaxWidth()
    if (onClick != null) {
        rowModifier = rowModifier
            .semantics { role = Role.Button }
            .clickable { onClick() }
    }
    Row(
        modifier = rowModifier
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(44.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(scheme.surfaceVariant),
            contentAlignment = Alignment.Center
        ) {
            icon(accent)
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(
                title,
                color = scheme.onSurface,
                fontWeight = FontWeight.Medium,
                fontSize = 14.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(2.dp))
            Text(
                subtitle,
                color = scheme.onSurfaceVariant,
                fontSize = 12.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
        if (onClick != null) {
            Spacer(Modifier.width(8.dp))
            DisclosureIcon(color = accent, modifier = Modifier.size(20.dp))
        }
    }
}
