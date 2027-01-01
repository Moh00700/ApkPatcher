package com.apkpatcher.ui

import androidx.compose.ui.platform.LocalContext
import com.apkpatcher.ui.theme.JetBrainsMonoFontFamily

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.ui.res.stringResource
import com.apkpatcher.R
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.SwipeToDismissBox
import androidx.compose.material3.SwipeToDismissBoxValue
import androidx.compose.material3.rememberSwipeToDismissBoxState
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.paging.LoadState
import androidx.paging.Pager
import androidx.paging.PagingConfig
import androidx.paging.PagingSource
import androidx.paging.compose.collectAsLazyPagingItems
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.pulltorefresh.rememberPullToRefreshState
import androidx.compose.runtime.rememberCoroutineScope
import kotlinx.coroutines.launch
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.decodeAppIcon
import com.apkpatcher.data.local.ScanRecord
import com.apkpatcher.util.AppJson
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale


@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HistoryContent(
    records: List<ScanRecord>,
    onOpen: (ScanRecord) -> Unit,
    onRescan: (ScanRecord) -> Unit = {},
    onDelete: (Long) -> Unit,
    onClear: () -> Unit,
    onCompareRecord: (ScanRecord) -> Unit = {},
    onImportApk: () -> Unit = {},
    historyTotalCount: Int = 0,
    historyPagingSourceFactory: (String, HistoryOutcomeFilter) -> PagingSource<Int, ScanRecord>
) {
    val scheme = MaterialTheme.colorScheme
    var showClearConfirm by remember { mutableStateOf(false) }
    var query by rememberSaveable { mutableStateOf("") }
    var compareBaselineId by remember { mutableStateOf<Long?>(null) }
    var diffPair by remember { mutableStateOf<Pair<ScanRecord, ScanRecord>?>(null) }
    var outcomeFilter by remember { mutableStateOf(HistoryOutcomeFilter.ALL) }
    // Swipe-to-delete with undo: the record stays hidden behind
    // pendingDelete until the snackbar is dismissed without Undo.
    var pendingDelete by remember { mutableStateOf<ScanRecord?>(null) }
    val snackbarHostState = remember { SnackbarHostState() }
    val historyScope = rememberCoroutineScope()
    val historyContext = LocalContext.current
    fun swipeDelete(rec: ScanRecord) {
        pendingDelete?.let { previous ->
            if (previous.id != rec.id) onDelete(previous.id)
        }
        pendingDelete = rec
        val deletedMsg = historyContext.getString(
            R.string.history_deleted_snackbar, rec.appLabel ?: rec.fileName
        )
        val undoLabel = historyContext.getString(R.string.action_undo)
        historyScope.launch {
            val result = snackbarHostState.showSnackbar(
                message = deletedMsg,
                actionLabel = undoLabel,
                duration = SnackbarDuration.Long
            )
            if (result == SnackbarResult.Dismissed && pendingDelete?.id == rec.id) {
                onDelete(rec.id)
            }
            if (pendingDelete?.id == rec.id) pendingDelete = null
        }
    }
    // Paging-backed history list: search/outcome filtering happens in SQL
    // (see ScanHistoryDao.pagingSource); the pager is recreated when the
    // query or outcome filter changes.
    val pager = remember(query, outcomeFilter) {
        Pager(PagingConfig(pageSize = 30, initialLoadSize = 30)) {
            historyPagingSourceFactory(query, outcomeFilter)
        }
    }
    val pagingItems = pager.flow.collectAsLazyPagingItems()

    fun parsedFindings(rec: ScanRecord): List<AnalysisResult> =
        AppJson.decodeOrNull<List<AnalysisResult>>(rec.findingsJson) ?: emptyList()

    // Diff (incl. JSON parsing of both records' findings) only when the
    // selected pair changes, not on every recomposition while shown.
    val historyDiff = remember(diffPair) {
        diffPair?.let { (before, after) ->
            diffFindings(parsedFindings(before), parsedFindings(after))
        }
    }
    Box(modifier = Modifier.fillMaxSize()) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 8.dp)
    ) {
        OutlinedCard(
            modifier = Modifier.fillMaxWidth().weight(1f),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
        ) {
            Column(Modifier.fillMaxSize().padding(16.dp)) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            stringResource(R.string.history_title),
                            modifier = Modifier.semantics { heading() },
                            color = scheme.onSurface,
                            fontWeight = FontWeight.Bold,
                            fontSize = 20.sp,
                            letterSpacing = 0.2.sp
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            stringResource(R.string.history_subtitle_saved, historyTotalCount),
                            color = scheme.onSurfaceVariant,
                            fontSize = 11.5.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    if (records.isNotEmpty()) {
                        TextButton(onClick = { showClearConfirm = true }) {
                            Text(stringResource(R.string.action_clear_all), color = redColor(), fontWeight = FontWeight.Normal, fontSize = 11.5.sp)
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))
                if (records.isNotEmpty()) {
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        modifier = Modifier.fillMaxWidth(),
                        placeholder = { Text(stringResource(R.string.search_label_package_file), fontSize = 12.sp) },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp)
                    )
                    Spacer(Modifier.height(8.dp))
                    SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                        HistoryOutcomeFilter.entries.forEachIndexed { index, filter ->
                            SegmentedButton(
                                selected = outcomeFilter == filter,
                                onClick = { outcomeFilter = filter },
                                shape = SegmentedButtonDefaults.itemShape(
                                    index = index,
                                    count = HistoryOutcomeFilter.entries.size
                                ),
                                label = {
                                    Text(
                                        when (filter) {
                                            HistoryOutcomeFilter.ALL -> "All"
                                            HistoryOutcomeFilter.PATCHABLE -> "Patchable"
                                            HistoryOutcomeFilter.ROOT_GATES -> "Root gates"
                                        },
                                        fontSize = 12.sp
                                    )
                                }
                            )
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                }

                if (historyTotalCount == 0) {
                    Column(
                        modifier = Modifier.fillMaxWidth().weight(1f),
                        verticalArrangement = Arrangement.Center,
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        ClockIcon(color = scheme.primary, modifier = Modifier.size(40.dp))
                        Spacer(Modifier.height(10.dp))
                        Text(
                            stringResource(R.string.history_empty_title),
                            color = scheme.onSurface,
                            fontWeight = FontWeight.Bold,
                            fontSize = 15.sp
                        )
                        Spacer(Modifier.height(5.dp))
                        Text(
                            stringResource(R.string.history_empty_body),
                            color = scheme.onSurfaceVariant,
                            fontSize = 12.sp,
                            lineHeight = 17.sp,
                            textAlign = TextAlign.Center
                        )
                        Spacer(Modifier.height(14.dp))
                        AppPrimaryButton(
                            text = stringResource(R.string.choose_apk_or_bundle),
                            onClick = onImportApk,
                            modifier = Modifier.fillMaxWidth(0.8f)
                        )
                    }
                } else {
                    PullToRefreshBox(
                        isRefreshing = pagingItems.loadState.refresh is LoadState.Loading,
                        onRefresh = { pagingItems.refresh() },
                        state = rememberPullToRefreshState(),
                        modifier = Modifier.fillMaxWidth().weight(1f)
                    ) {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        if (pagingItems.itemCount == 0 &&
                            pagingItems.loadState.refresh is LoadState.NotLoading
                        ) {
                            item {
                                Text(
                                    stringResource(R.string.history_no_match, query),
                                    color = scheme.onSurfaceVariant,
                                    fontSize = 12.sp,
                                    modifier = Modifier.fillMaxWidth().padding(vertical = 16.dp),
                                    textAlign = TextAlign.Center
                                )
                            }
                        }
                        items(
                            count = pagingItems.itemCount,
                            key = { index -> pagingItems.peek(index)?.id ?: index }
                        ) { index ->
                            val rec = pagingItems.peek(index)
                            if (rec != null && rec.id != pendingDelete?.id) {
                            HistoryRow(
                                modifier = Modifier.animateItem(),
                                onSwipeDismiss = { swipeDelete(rec) },
                                rec = rec,
                                onOpen = { onOpen(rec) },
                                onRescan = { onRescan(rec) },
                                onDelete = { onDelete(rec.id) },
                                isCompareBaseline = compareBaselineId == rec.id,
                                onDiffCurrent = { onCompareRecord(rec) },
                                onToggleCompare = {
                                    val baselineId = compareBaselineId
                                    when {
                                        baselineId == null -> compareBaselineId = rec.id
                                        baselineId == rec.id -> compareBaselineId = null
                                        else -> {
                                            val baseline =
                                                pagingItems.itemSnapshotList.firstOrNull { it?.id == baselineId }
                                                    ?: records.firstOrNull { it.id == baselineId }
                                            compareBaselineId = null
                                            if (baseline != null) diffPair = baseline to rec
                                        }
                                    }
                                }
                            )
                            }
                        }
                        if (pagingItems.loadState.append is LoadState.Loading) {
                            item {
                                Box(
                                    modifier = Modifier.fillMaxWidth().padding(12.dp),
                                    contentAlignment = Alignment.Center
                                ) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(18.dp),
                                        strokeWidth = 2.dp
                                    )
                                }
                            }
                        }
                    }
                    }
                }
            }
        }
        Spacer(Modifier.height(6.dp))
    }
    SnackbarHost(
        hostState = snackbarHostState,
        modifier = Modifier
            .align(Alignment.BottomCenter)
            .padding(horizontal = 16.dp, vertical = 8.dp)
    )
    }

    if (showClearConfirm) {
        AlertDialog(
            onDismissRequest = { showClearConfirm = false },
            shape = RoundedCornerShape(24.dp),
            title = { Text(stringResource(R.string.history_clear_title)) },
            text = {
                Text(stringResource(R.string.history_clear_body))
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showClearConfirm = false
                        onClear()
                    }
                ) {
                    Text(stringResource(R.string.action_clear_all), color = redColor(), fontWeight = FontWeight.Normal)
                }
            },
            dismissButton = {
                TextButton(onClick = { showClearConfirm = false }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }

    diffPair?.let { (before, after) ->
        val diff = requireNotNull(historyDiff) { "diff not computed for the selected pair" }
        AlertDialog(
            onDismissRequest = { diffPair = null },
            shape = RoundedCornerShape(24.dp),
            title = {
                Text(
                    stringResource(
                        R.string.diff_title_from_to,
                        before.appLabel ?: before.fileName,
                        after.appLabel ?: after.fileName
                    )
                )
            },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 420.dp)
                        .verticalScroll(rememberScrollState())
                ) {
                    Text(
                        stringResource(R.string.diff_counts, diff.added.size, diff.removed.size, diff.changed.size),
                        color = scheme.onSurface,
                        fontWeight = FontWeight.Normal,
                        fontSize = 12.5.sp
                    )
                    Spacer(Modifier.height(10.dp))
                    DiffSection("Added", greenColor(), diff.added.map { it.location })
                    DiffSection("Removed", redColor(), diff.removed.map { it.location })
                    DiffSection(
                        "Changed",
                        goldColor(),
                        diff.changed.map { (old, new) ->
                            "${new.location}: ${old.confidence}%/${old.type} → ${new.confidence}%/${new.type}"
                        }
                    )
                    if (diff.added.isEmpty() && diff.removed.isEmpty() && diff.changed.isEmpty()) {
                        Text(
                            stringResource(R.string.diff_no_differences),
                            color = scheme.onSurfaceVariant,
                            fontSize = 12.sp
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { diffPair = null }) { Text(stringResource(R.string.close)) }
            }
        )
    }
}


@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
private fun HistoryRow(
    modifier: Modifier = Modifier,
    onSwipeDismiss: (() -> Unit)? = null,
    rec: ScanRecord,
    onOpen: () -> Unit,
    onRescan: () -> Unit,
    onDelete: () -> Unit,
    isCompareBaseline: Boolean = false,
    onDiffCurrent: () -> Unit = {},
    onToggleCompare: () -> Unit = {}
) {
    @Composable
    fun historyCard() {
    OutlinedCard(
        modifier = modifier.fillMaxWidth().clip(RoundedCornerShape(24.dp)).clickable(onClick = onOpen),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Column {
        Row(
            modifier = Modifier.fillMaxWidth().padding(12.dp),
            verticalAlignment = Alignment.Top
        ) {
            val iconBitmap = remember(rec.iconPng) { decodeAppIcon(rec.iconPng)?.asImageBitmap() }
            if (iconBitmap != null) {
                Image(
                    bitmap = iconBitmap,
                    contentDescription = null,
                    modifier = Modifier
                        .size(36.dp)
                        .clip(RoundedCornerShape(12.dp)),
                    contentScale = ContentScale.Crop
                )
            } else {
                Box(
                    modifier = Modifier
                        .size(36.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        (rec.appLabel ?: rec.fileName).take(1).uppercase(Locale.getDefault()),
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.Medium,
                        fontSize = 14.sp
                    )
                }
            }
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    rec.appLabel ?: rec.fileName,
                    color = MaterialTheme.colorScheme.onSurface,
                    fontWeight = FontWeight.Normal,
                    fontSize = 12.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                val pkgLine = listOfNotNull(
                    rec.packageName,
                    rec.versionName?.let { "v$it" },
                    rec.versionCode?.let { "($it)" }
                ).joinToString(" · ")
                if (pkgLine.isNotBlank()) {
                    Text(
                        pkgLine,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 10.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(Modifier.height(2.dp))
                Text(
                    stringResource(R.string.history_record_meta, rec.findingCount, rec.patchableCount, formatTimestamp(rec.scannedAt)),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 10.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
            // FlowRow: actions wrap onto a second end-aligned line on
            // narrow phones (320-360dp) instead of clipping off-card.
            FlowRow(
                modifier = Modifier.fillMaxWidth().padding(start = 12.dp, end = 12.dp, bottom = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(2.dp, Alignment.End),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                TextButton(onClick = onDiffCurrent) {
                    Text(
                        stringResource(R.string.history_diff_vs_current),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Normal
                    )
                }
                TextButton(onClick = onToggleCompare) {
                    Text(
                        if (isCompareBaseline) "Selected" else "Compare",
                        color = if (isCompareBaseline) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Normal
                    )
                }
                val rescanCd = stringResource(R.string.history_rescan_cd)
                val deleteCd = stringResource(R.string.history_delete_cd)
                if (!rec.sourceUri.isNullOrBlank()) {
                    TextButton(
                        onClick = onRescan,
                        modifier = Modifier.semantics { contentDescription = rescanCd }
                    ) {
                        RefreshIcon(color = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                    }
                }
                TextButton(
                    onClick = onDelete,
                    modifier = Modifier.semantics { contentDescription = deleteCd }
                ) {
                    CloseIcon(color = redColor(), modifier = Modifier.size(16.dp))
                }
            }
        }
    }
    }

    if (onSwipeDismiss == null) {
        historyCard()
    } else {
        val dismissState = rememberSwipeToDismissBoxState(
            confirmValueChange = { value ->
                if (value == SwipeToDismissBoxValue.EndToStart) {
                    onSwipeDismiss.invoke()
                    false
                } else {
                    false
                }
            }
        )
        SwipeToDismissBox(
            state = dismissState,
            enableDismissFromStartToEnd = false,
            backgroundContent = {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .clip(RoundedCornerShape(24.dp))
                        .background(MaterialTheme.colorScheme.errorContainer),
                    contentAlignment = Alignment.CenterEnd
                ) {
                    TrashIcon(
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(end = 16.dp).size(20.dp)
                    )
                }
            }
        ) {
            historyCard()
        }
    }
}

private fun formatTimestamp(ts: Long): String =
    SimpleDateFormat("MMM d, HH:mm", Locale.getDefault()).format(Date(ts))
